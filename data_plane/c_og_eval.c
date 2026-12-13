/*
 * OrthoGuard-XDP Phase 7B v2 offline cascaded evaluator (userspace
 * twin of the tier1 + tier2 BPF programs; shared integer logic lives
 * in og_common.h).
 *
 * Usage:
 *   c_og_eval <tier1.csv> <tier2.csv> <flows18.csv> <out.csv>
 *             [--sticky-weight-x10 N] [--sticky-weight N]
 *             [--other-weight N] [--tier2-threshold N]
 *   c_og_eval --test-csum
 *
 * Tier2 consensus mapping (v2, predictable for parity tests):
 * og_tier2_consensus in og_common.h is NOT used here. Instead the
 * file-local og_norm_consensus_v2 below mirrors
 * orthoguard_tier2.bpf.c exactly: sticky expert weight sw,
 * other experts weight ow, both-zero defaults to sw=ow=10,
 * norm_score = ((__s64)weighted * 10) / (sw + 2*ow) in [-1000,1000]
 * (computed by unsigned magnitude, identical for total > 0), and
 * tier2_class = 1 exactly when norm_score >= threshold.
 *
 * Legacy CLI mapping: --sticky-weight-x10 Wx (default 20, now
 * required 0..1000; the legacy negative range cannot map to the
 * v2 unsigned weights) maps to sw = Wx with ow = 10 fixed. This
 * preserves the old sticky:other ratio exactly (old weights were
 * Wx:10:10, new weights are Wx:10:10); only the score scale
 * changes, from the old weighted sum divided by 10 to the
 * normalized score above. --sticky-weight N, when given, sets sw
 * directly and takes precedence over --sticky-weight-x10;
 * --other-weight N sets ow directly (default 10). Giving both
 * --sticky-weight-x10 and --sticky-weight is allowed, with
 * --sticky-weight winning regardless of argument order.
 * --tier2-threshold is now in the new normalized scale
 * [-1000, 1000] (the tier2 cfg field tier2_vote_threshold), NOT
 * the old x10-weighted scale: callers must convert old thresholds
 * (e.g. old 10 at Wx=20 is decision-equivalent to about 25 here,
 * since norm = old_weighted * 100 / (Wx + 20) before truncations)
 * or pass a threshold calibrated in the new scale. The BPF twin
 * compares norm_score >= cfg->tier2_vote_threshold directly, and
 * this tool mirrors that comparison exactly.
 *
 * --test-csum mode: deterministic self-test of og_csum_replace2
 * (see og_run_test_csum below). Prints exactly one JSON line and
 * nothing else; exit 0 iff all 100 cases pass.
 *
 * tier1.csv contract:
 *   header node_id,feature_id,is_leaf,leaf_class,left_child,
 *   right_child,threshold; rows in flat node order, at most 32;
 *   threshold is an integer.
 *
 * tier2.csv contract:
 *   header expert_id,node_id,feature_id,is_leaf,leaf_class,
 *   leaf_score,left_child,right_child,threshold; rows grouped by
 *   expert 0,1,2 with node_id sequential within each expert, at
 *   most 1024 nodes per expert; leaf_score is an integer in
 *   [-100, 100] (stored 0 on internal nodes).
 *
 * flows18.csv contract: the 18 features in v2 contract order
 * (win_bytes, ewma_pkt_len, win_min_pkt_len, win_max_pkt_len,
 * win_pkt_len_span, win_small_pkt_cnt, win_pkts, win_duration_us,
 * ewma_iat_us, win_min_iat_us, win_max_iat_us, win_iat_span_us,
 * handshake_rtt_us, win_psh_cnt, win_ack_cnt, win_srv_pkts,
 * win_srv_bytes, win_asym_ratio_x100) plus expert_id, located by
 * header name. The legacy pre-v2 column names (pkt_count,
 * byte_count, mean_pkt_len, ... asym_ratio_x100) are still accepted
 * as aliases for the same positions, so existing flows files keep
 * working; v2 names win when both are present for a feature.
 *
 * out.csv: header tier1_class,tier2_class,weighted_score,
 * disagreement_flag (column names unchanged for compatibility),
 * then one row per input data row. weighted_score now carries the
 * v2 norm_score, and tier2_class is 1 exactly when it is >= the
 * tier2 threshold (new normalized scale).
 *
 * All arithmetic is integer. CSV splitting is a manual comma split
 * that preserves empty fields, so an empty numeric field is an
 * error instead of silently shifting later values left. Exit
 * status is non-zero on any parse or validation error.
 */

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "og_common.h"

#define OG_MAX_COLUMNS 64
#define OG_LINE_MAX 2048

/* v2 (og_feature_id18) column names, in contract order. */
static const char *const og_feature_names18[OG_NUM_FEATURES] = {
	"win_bytes",
	"ewma_pkt_len",
	"win_min_pkt_len",
	"win_max_pkt_len",
	"win_pkt_len_span",
	"win_small_pkt_cnt",
	"win_pkts",
	"win_duration_us",
	"ewma_iat_us",
	"win_min_iat_us",
	"win_max_iat_us",
	"win_iat_span_us",
	"handshake_rtt_us",
	"win_psh_cnt",
	"win_ack_cnt",
	"win_srv_pkts",
	"win_srv_bytes",
	"win_asym_ratio_x100",
};

/* Legacy pre-v2 column names for the same 18 positions, accepted
 * as aliases so existing flows18.csv files keep working. */
static const char *const og_feature_names18_legacy[OG_NUM_FEATURES] = {
	"pkt_count",
	"byte_count",
	"mean_pkt_len",
	"min_pkt_len",
	"max_pkt_len",
	"duration_us",
	"mean_iat_us",
	"min_iat_us",
	"max_iat_us",
	"syn_cnt",
	"psh_cnt",
	"ack_cnt",
	"pkt_len_span",
	"iat_span_us",
	"small_pkt_cnt",
	"srv_pkts",
	"srv_bytes",
	"asym_ratio_x100",
};

static struct og_dt_node og_tier1_nodes[OG_TIER1_MAX_NODES];
static struct og_dt_node og_tier2_nodes[OG_NUM_EXPERTS]
				       [OG_TIER2_MAX_NODES_PER_EXPERT];

/*
 * Normalized tier2 consensus (v2; identical logic to
 * orthoguard_tier2.bpf.c). See the file header for the formula
 * and the legacy CLI mapping. cfg carries sticky_weight /
 * other_weight; a NULL cfg uses the 10/10 default; both-zero
 * weights also default to 10/10. The unsigned-magnitude division
 * equals the C truncating signed result for total > 0.
 */
static inline __attribute__((always_inline)) __s32 og_norm_consensus_v2(
	const __s16 scores[3], __u32 sticky_id, const struct og_rt_config *cfg)
{
	__u32 sw = 10;
	__u32 ow = 10;
	__u64 total = 0;
	__s64 weighted = 0;
	__s64 scaled = 0;

	if (!scores)
		return 0;

	if (cfg) {
		sw = cfg->sticky_weight;
		ow = cfg->other_weight;
	}
	if (sw == 0 && ow == 0) {
		sw = 10;
		ow = 10;
	}

	total = (__u64)sw + 2ULL * (__u64)ow;
	if (total == 0)
		return 0;

	if (sticky_id == 0) {
		weighted = (__s64)sw * (__s64)scores[0] +
			   (__s64)ow * (__s64)scores[1] +
			   (__s64)ow * (__s64)scores[2];
	} else if (sticky_id == 1) {
		weighted = (__s64)ow * (__s64)scores[0] +
			   (__s64)sw * (__s64)scores[1] +
			   (__s64)ow * (__s64)scores[2];
	} else if (sticky_id == 2) {
		weighted = (__s64)ow * (__s64)scores[0] +
			   (__s64)ow * (__s64)scores[1] +
			   (__s64)sw * (__s64)scores[2];
	} else {
		weighted = (__s64)ow * ((__s64)scores[0] +
					(__s64)scores[1] +
					(__s64)scores[2]);
	}

	scaled = weighted * 10;
	if (scaled >= 0)
		return (__s32)((__u64)scaled / total);
	return -(__s32)((__u64)(-scaled) / total);
}

/* Deterministic LCG (Numerical Recipes constants), fixed seed in
 * og_run_test_csum below; the high byte is used per step. */
static __u32 og_lcg_next(__u32 *state)
{
	*state = *state * 1664525U + 1013904223U;
	return *state;
}

static unsigned char og_lcg_byte(__u32 *state)
{
	return (unsigned char)(og_lcg_next(state) >> 24);
}

/* Host-domain 16-bit load used by the checksum self-test, so the
 * words summed here are in exactly the representation
 * og_csum_replace2 sees through its __be16 pointers. */
static __be16 og_rd16(const unsigned char *p)
{
	__be16 v = 0;

	memcpy(&v, p, sizeof(v));
	return v;
}

/* Full ones-complement TCP checksum over pseudo-header + the
 * 20-byte TCP header in tcph (checksum word treated as zero),
 * returned as the __be16 value to store at tcph+16. Folding is
 * end-around-carry, matching og_csum_replace2. */
static __be16 og_full_tcp_csum(const unsigned char *pseudo,
			       unsigned int pseudo_len,
			       const unsigned char *tcph)
{
	__u32 sum = 0;
	unsigned int i;

	for (i = 0; i + 1U < pseudo_len; i += 2U)
		sum += (__u32)og_rd16(pseudo + i);
	for (i = 0; i + 1U < 20U; i += 2U) {
		if (i == 16U)
			continue;
		sum += (__u32)og_rd16(tcph + i);
	}
	while (sum > 0xffffU)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (__be16)((~sum) & 0xffffU);
}

union og_tcph_buf {
	unsigned char b[20];
	__be16 w[10];
};

/*
 * --test-csum self-test: 100 deterministic cases alternating an
 * IPv4 pseudo-header (src/dst 4 bytes each, zero, proto 6, length
 * 20) and an IPv6 pseudo-header (src/dst 16 bytes each, length 20,
 * next header 6). Per case the checksum field is filled with
 * og_full_tcp_csum, the header is copied, the flags byte at
 * offset 13 is mutated to (old & 0xD0) | 0x04, the copied checksum
 * is fixed with og_csum_replace2, and the full checksum is
 * recomputed on the copy and compared. Ones-complement has dual
 * zero representations (0x0000 and 0xffff denote the same residue),
 * so those two values compare equal here. Prints exactly one JSON
 * line; returns 0 iff every case passes.
 */
static int og_run_test_csum(void)
{
	__u32 state = 0x9e3779b9U;
	int failed = 0;
	int tc_i;

	for (tc_i = 0; tc_i < 100; tc_i++) {
		unsigned char pseudo[40];
		unsigned int pseudo_len = 0;
		union og_tcph_buf tcph_u;
		union og_tcph_buf copy_u;
		__be16 old_word = 0;
		__be16 new_word = 0;
		__be16 expected = 0;
		__be16 actual = 0;
		int equal;
		int i;

		memset(pseudo, 0, sizeof(pseudo));
		if ((tc_i & 1) == 0) {
			pseudo_len = 12;
			for (i = 0; i < 8; i++)
				pseudo[i] = og_lcg_byte(&state);
			pseudo[8] = 0;
			pseudo[9] = 6;
			pseudo[10] = 0;
			pseudo[11] = 20;
		} else {
			pseudo_len = 40;
			for (i = 0; i < 32; i++)
				pseudo[i] = og_lcg_byte(&state);
			pseudo[32] = 0;
			pseudo[33] = 0;
			pseudo[34] = 0;
			pseudo[35] = 20;
			pseudo[36] = 6;
			pseudo[37] = 0;
			pseudo[38] = 0;
			pseudo[39] = 0;
		}

		for (i = 0; i < 20; i++)
			tcph_u.b[i] = og_lcg_byte(&state);
		tcph_u.w[8] = og_full_tcp_csum(pseudo, pseudo_len,
					      tcph_u.b);

		memcpy(copy_u.b, tcph_u.b, sizeof(copy_u.b));
		old_word = copy_u.w[6];
		copy_u.b[13] = (unsigned char)((copy_u.b[13] & 0xD0U) |
					       0x04U);
		new_word = copy_u.w[6];
		og_csum_replace2(&copy_u.w[8], old_word, new_word);

		expected = og_full_tcp_csum(pseudo, pseudo_len, copy_u.b);
		actual = copy_u.w[8];
		equal = (expected == actual) ||
			((expected == 0 || expected == 0xffffU) &&
			 (actual == 0 || actual == 0xffffU));
		if (!equal)
			failed++;
	}

	printf("{\"test_csum\":{\"cases\":100,\"pass\":%s,\"failed\":%d}}\n",
	       failed == 0 ? "true" : "false", failed);
	return failed == 0 ? 0 : 1;
}

static int og_parse_ll_field(const char *text, long long *out)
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

static int og_parse_tier1_model(const char *path, int *out_num)
{
	FILE *f;
	char line[OG_LINE_MAX];
	int lineno = 0;
	int num = 0;
	int first_line = 1;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "c_og_eval: cannot open tier1 model '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), f) != NULL) {
		char *fields[7];
		long long vals[7];
		int nfields;
		int i;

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
				"c_og_eval: %s:%d: expected 7 tier1 fields\n",
				path, lineno);
			fclose(f);
			return -1;
		}
		for (i = 0; i < 7; i++) {
			if (og_parse_ll_field(fields[i], &vals[i]) != 0) {
				fprintf(stderr,
					"c_og_eval: %s:%d: bad integer field '%s'\n",
					path, lineno, fields[i]);
				fclose(f);
				return -1;
			}
		}
		if (num >= OG_TIER1_MAX_NODES) {
			fprintf(stderr,
				"c_og_eval: %s:%d: more than %d tier1 nodes\n",
				path, lineno, OG_TIER1_MAX_NODES);
			fclose(f);
			return -1;
		}
		if (vals[1] < 0 || vals[1] > 65535 || vals[2] < 0 ||
		    vals[2] > 255 || vals[3] < 0 || vals[3] > 255 ||
		    vals[4] < 0 || vals[4] > 65535 || vals[5] < 0 ||
		    vals[5] > 65535) {
			fprintf(stderr,
				"c_og_eval: %s:%d: tier1 field out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}

		/* vals[0] (node_id) is parsed for validity; row order
		 * defines the flat node indices. */
		memset(&og_tier1_nodes[num], 0, sizeof(og_tier1_nodes[num]));
		og_tier1_nodes[num].feature_id = (__u16)vals[1];
		og_tier1_nodes[num].is_leaf = (__u8)vals[2];
		og_tier1_nodes[num].leaf_class = (__u8)vals[3];
		og_tier1_nodes[num].left_child = (__u16)vals[4];
		og_tier1_nodes[num].right_child = (__u16)vals[5];
		og_tier1_nodes[num].leaf_score = 0;
		og_tier1_nodes[num].pad = 0;
		og_tier1_nodes[num].threshold = (__s64)vals[6];
		num++;
	}

	if (ferror(f)) {
		fprintf(stderr, "c_og_eval: error reading tier1 model '%s': %s\n",
			path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);

	if (num == 0) {
		fprintf(stderr, "c_og_eval: tier1 model '%s' has no node rows\n",
			path);
		return -1;
	}

	*out_num = num;
	return 0;
}

static int og_parse_tier2_model(const char *path, int counts[OG_NUM_EXPERTS])
{
	FILE *f;
	char line[OG_LINE_MAX];
	int lineno = 0;
	int first_line = 1;
	int total = 0;
	int e;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "c_og_eval: cannot open tier2 model '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	for (e = 0; e < OG_NUM_EXPERTS; e++)
		counts[e] = 0;

	while (fgets(line, sizeof(line), f) != NULL) {
		char *fields[9];
		long long vals[9];
		int nfields;
		int i;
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
				"c_og_eval: %s:%d: expected 9 tier2 fields\n",
				path, lineno);
			fclose(f);
			return -1;
		}
		for (i = 0; i < 9; i++) {
			if (og_parse_ll_field(fields[i], &vals[i]) != 0) {
				fprintf(stderr,
					"c_og_eval: %s:%d: bad integer field '%s'\n",
					path, lineno, fields[i]);
				fclose(f);
				return -1;
			}
		}
		if (vals[0] < 0 || vals[0] >= OG_NUM_EXPERTS) {
			fprintf(stderr,
				"c_og_eval: %s:%d: expert_id out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}
		if (vals[2] < 0 || vals[2] > 65535 || vals[3] < 0 ||
		    vals[3] > 255 || vals[4] < 0 || vals[4] > 255 ||
		    vals[5] < -100 || vals[5] > 100 || vals[6] < 0 ||
		    vals[6] > 65535 || vals[7] < 0 || vals[7] > 65535) {
			fprintf(stderr,
				"c_og_eval: %s:%d: tier2 field out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}

		expert = (int)vals[0];
		slot = counts[expert];
		if (slot >= OG_TIER2_MAX_NODES_PER_EXPERT) {
			fprintf(stderr,
				"c_og_eval: %s:%d: more than %d nodes for expert %d\n",
				path, lineno, OG_TIER2_MAX_NODES_PER_EXPERT,
				expert);
			fclose(f);
			return -1;
		}

		/* vals[1] (node_id) is parsed for validity; rows are
		 * stored in input order within their expert, which is
		 * the sequential node order the contract promises. */
		memset(&og_tier2_nodes[expert][slot], 0,
		       sizeof(og_tier2_nodes[expert][slot]));
		og_tier2_nodes[expert][slot].feature_id = (__u16)vals[2];
		og_tier2_nodes[expert][slot].is_leaf = (__u8)vals[3];
		og_tier2_nodes[expert][slot].leaf_class = (__u8)vals[4];
		og_tier2_nodes[expert][slot].left_child = (__u16)vals[6];
		og_tier2_nodes[expert][slot].right_child = (__u16)vals[7];
		og_tier2_nodes[expert][slot].leaf_score = (__s16)vals[5];
		og_tier2_nodes[expert][slot].pad = 0;
		og_tier2_nodes[expert][slot].threshold = (__s64)vals[8];
		counts[expert]++;
		total++;
	}

	if (ferror(f)) {
		fprintf(stderr, "c_og_eval: error reading tier2 model '%s': %s\n",
			path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);

	if (total == 0) {
		fprintf(stderr, "c_og_eval: tier2 model '%s' has no node rows\n",
			path);
		return -1;
	}

	return 0;
}

int main(int argc, char **argv)
{
	const char *tier1_path;
	const char *tier2_path;
	const char *flows_path;
	const char *out_path;
	long long sticky_ll = 20;
	long long sticky_new_ll = 0;
	long long other_ll = 10;
	long long threshold_ll = 0;
	int sticky_x10_given = 0;
	int sticky_given = 0;
	int other_given = 0;
	__u32 sticky_weight = 20;
	__u32 other_weight = 10;
	struct og_rt_config consensus_cfg;
	__s32 tier2_threshold;
	int num_tier1 = 0;
	int tier2_counts[OG_NUM_EXPERTS];
	FILE *flows;
	FILE *out;
	char line[OG_LINE_MAX];
	char *header_fields[OG_MAX_COLUMNS];
	int column_index[OG_NUM_FEATURES];
	int expert_column = -1;
	int ncols = 0;
	int i;
	int argi;

	if (argc >= 2 && strcmp(argv[1], "--test-csum") == 0)
		return og_run_test_csum();

	if (argc < 5) {
		fprintf(stderr,
			"usage: %s <tier1.csv> <tier2.csv> <flows18.csv> <out.csv> [--sticky-weight-x10 N] [--sticky-weight N] [--other-weight N] [--tier2-threshold N] | --test-csum\n",
			argv[0]);
		return 2;
	}
	tier1_path = argv[1];
	tier2_path = argv[2];
	flows_path = argv[3];
	out_path = argv[4];

	for (argi = 5; argi < argc; argi++) {
		if (strcmp(argv[argi], "--sticky-weight-x10") == 0) {
			/* Legacy: Wx maps to sw = Wx, ow = 10. The
			 * legacy negative range has no v2 unsigned
			 * mapping and is rejected here. */
			if (argi + 1 >= argc ||
			    og_parse_ll_field(argv[++argi], &sticky_ll) != 0 ||
			    sticky_ll < 0 || sticky_ll > 1000) {
				fprintf(stderr,
					"c_og_eval: bad --sticky-weight-x10 value\n");
				return 2;
			}
			sticky_x10_given = 1;
		} else if (strcmp(argv[argi], "--sticky-weight") == 0) {
			if (argi + 1 >= argc ||
			    og_parse_ll_field(argv[++argi],
					      &sticky_new_ll) != 0 ||
			    sticky_new_ll < 0 ||
			    sticky_new_ll > INT_MAX) {
				fprintf(stderr,
					"c_og_eval: bad --sticky-weight value\n");
				return 2;
			}
			sticky_given = 1;
		} else if (strcmp(argv[argi], "--other-weight") == 0) {
			if (argi + 1 >= argc ||
			    og_parse_ll_field(argv[++argi],
					      &other_ll) != 0 ||
			    other_ll < 0 || other_ll > INT_MAX) {
				fprintf(stderr,
					"c_og_eval: bad --other-weight value\n");
				return 2;
			}
			other_given = 1;
		} else if (strcmp(argv[argi], "--tier2-threshold") == 0) {
			if (argi + 1 >= argc ||
			    og_parse_ll_field(argv[++argi],
					      &threshold_ll) != 0 ||
			    threshold_ll < INT_MIN || threshold_ll > INT_MAX) {
				fprintf(stderr,
					"c_og_eval: bad --tier2-threshold value\n");
				return 2;
			}
		} else {
			fprintf(stderr, "c_og_eval: unknown argument '%s'\n",
				argv[argi]);
			return 2;
		}
	}
	/* Precedence: --sticky-weight over --sticky-weight-x10 over
	 * the historical default 20; ow is 10 unless --other-weight
	 * was given. */
	if (sticky_given)
		sticky_weight = (__u32)sticky_new_ll;
	else if (sticky_x10_given)
		sticky_weight = (__u32)sticky_ll;
	else
		sticky_weight = 20;
	if (other_given)
		other_weight = (__u32)other_ll;
	else
		other_weight = 10;
	memset(&consensus_cfg, 0, sizeof(consensus_cfg));
	consensus_cfg.sticky_weight = sticky_weight;
	consensus_cfg.other_weight = other_weight;
	tier2_threshold = (__s32)threshold_ll;

	if (og_parse_tier1_model(tier1_path, &num_tier1) != 0)
		return 1;
	if (og_parse_tier2_model(tier2_path, tier2_counts) != 0)
		return 1;

	flows = fopen(flows_path, "r");
	if (!flows) {
		fprintf(stderr, "c_og_eval: cannot open flows '%s': %s\n",
			flows_path, strerror(errno));
		return 1;
	}

	if (fgets(line, sizeof(line), flows) == NULL) {
		fprintf(stderr, "c_og_eval: flows '%s' is empty\n", flows_path);
		fclose(flows);
		return 1;
	}
	og_strip_eol(line);
	ncols = og_split_csv(line, header_fields, OG_MAX_COLUMNS);
	if (ncols <= 0) {
		fprintf(stderr, "c_og_eval: flows '%s' has a bad header row\n",
			flows_path);
		fclose(flows);
		return 1;
	}

	for (i = 0; i < OG_NUM_FEATURES; i++) {
		int j;
		int found = -1;
		int alias;

		/* v2 name first, then the legacy alias for the same
		 * position, so existing flows files keep working. */
		for (alias = 0; alias < 2 && found < 0; alias++) {
			const char *want = alias == 0 ?
				og_feature_names18[i] :
				og_feature_names18_legacy[i];

			for (j = 0; j < ncols; j++) {
				char *name = header_fields[j];

				while (*name == ' ' || *name == '\t')
					name++;
				if (strcmp(name, want) == 0) {
					found = j;
					break;
				}
			}
		}
		if (found < 0) {
			fprintf(stderr,
				"c_og_eval: flows header is missing feature column '%s'\n",
				og_feature_names18[i]);
			fclose(flows);
			return 1;
		}
		column_index[i] = found;
	}

	for (i = 0; i < ncols; i++) {
		char *name = header_fields[i];

		while (*name == ' ' || *name == '\t')
			name++;
		if (strcmp(name, "expert_id") == 0) {
			expert_column = i;
			break;
		}
	}
	if (expert_column < 0) {
		fprintf(stderr,
			"c_og_eval: flows header is missing expert_id column\n");
		fclose(flows);
		return 1;
	}

	out = fopen(out_path, "w");
	if (!out) {
		fprintf(stderr, "c_og_eval: cannot open output '%s': %s\n",
			out_path, strerror(errno));
		fclose(flows);
		return 1;
	}
	fprintf(out, "tier1_class,tier2_class,weighted_score,disagreement_flag\n");

	while (fgets(line, sizeof(line), flows) != NULL) {
		char *fields[OG_MAX_COLUMNS];
		__s64 feat[18];
		long long expert_ll = 0;
		int nfields;
		int errors = 0;
		int e;
		__u8 tier1_class;
		__s16 scores[3];
		__u8 clss[3];
		__s32 norm_score = 0;
		__u8 disagreement = 0;
		__u32 tier2_class;

		og_strip_eol(line);
		if (line[0] == '\0')
			continue;

		nfields = og_split_csv(line, fields, OG_MAX_COLUMNS);
		if (nfields <= 0) {
			fprintf(stderr, "c_og_eval: bad flows row\n");
			fclose(out);
			fclose(flows);
			return 1;
		}

		for (i = 0; i < OG_NUM_FEATURES; i++) {
			long long v = 0;

			if (column_index[i] >= nfields ||
			    og_parse_ll_field(fields[column_index[i]], &v) != 0)
				errors = 1;
			feat[i] = (__s64)v;
		}
		if (expert_column >= nfields ||
		    og_parse_ll_field(fields[expert_column], &expert_ll) != 0 ||
		    expert_ll < 0 || expert_ll >= OG_NUM_EXPERTS)
			errors = 1;

		if (errors) {
			fprintf(stderr,
				"c_og_eval: non-integer, missing, or out-of-range value in flows row\n");
			fclose(out);
			fclose(flows);
			return 1;
		}

		tier1_class = og_tier1_eval_array(feat, og_tier1_nodes,
						  (__u32)num_tier1);
		for (e = 0; e < OG_NUM_EXPERTS; e++) {
			scores[e] = og_tier2_eval_array(
				feat, og_tier2_nodes[e],
				(__u32)tier2_counts[e], &clss[e]);
		}
		norm_score = og_norm_consensus_v2(scores,
						    (__u32)expert_ll,
						    &consensus_cfg);
		disagreement = (clss[0] != clss[1] ||
				clss[1] != clss[2]) ? 1 : 0;
		tier2_class = norm_score >= tier2_threshold ? 1U : 0U;

		fprintf(out, "%u,%u,%d,%u\n", (unsigned int)tier1_class,
			(unsigned int)tier2_class, (int)norm_score,
			(unsigned int)disagreement);
	}

	if (ferror(flows)) {
		fprintf(stderr, "c_og_eval: error reading flows '%s': %s\n",
			flows_path, strerror(errno));
		fclose(out);
		fclose(flows);
		return 1;
	}
	if (fclose(out) != 0) {
		fprintf(stderr, "c_og_eval: cannot finish output '%s': %s\n",
			out_path, strerror(errno));
		fclose(flows);
		return 1;
	}
	fclose(flows);
	return 0;
}
