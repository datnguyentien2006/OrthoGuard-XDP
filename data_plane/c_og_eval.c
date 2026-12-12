/*
 * OrthoGuard-XDP Phase 2 offline cascaded evaluator (userspace twin
 * of the tier1 + tier2 BPF programs; shared integer logic lives in
 * og_common.h).
 *
 * Usage:
 *   c_og_eval <tier1.csv> <tier2.csv> <flows18.csv> <out.csv>
 *             [--sticky-weight-x10 N] [--tier2-threshold N]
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
 * flows18.csv contract: the 18 feature columns (pkt_count,
 * byte_count, mean_pkt_len, min_pkt_len, max_pkt_len, duration_us,
 * mean_iat_us, min_iat_us, max_iat_us, syn_cnt, psh_cnt, ack_cnt,
 * pkt_len_span, iat_span_us, small_pkt_cnt, srv_pkts, srv_bytes,
 * asym_ratio_x100) plus expert_id, located by header name.
 *
 * out.csv: header tier1_class,tier2_class,weighted_score,
 * disagreement_flag, then one row per input data row. tier2_class
 * is 1 exactly when weighted_score >= the tier2 threshold.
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

static const char *const og_feature_names18[OG_NUM_FEATURES] = {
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
	long long threshold_ll = 0;
	__s32 sticky_weight_x10;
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

	if (argc < 5) {
		fprintf(stderr,
			"usage: %s <tier1.csv> <tier2.csv> <flows18.csv> <out.csv> [--sticky-weight-x10 N] [--tier2-threshold N]\n",
			argv[0]);
		return 2;
	}
	tier1_path = argv[1];
	tier2_path = argv[2];
	flows_path = argv[3];
	out_path = argv[4];

	for (argi = 5; argi < argc; argi++) {
		if (strcmp(argv[argi], "--sticky-weight-x10") == 0) {
			if (argi + 1 >= argc ||
			    og_parse_ll_field(argv[++argi], &sticky_ll) != 0 ||
			    sticky_ll < -1000 || sticky_ll > 1000) {
				fprintf(stderr,
					"c_og_eval: bad --sticky-weight-x10 value\n");
				return 2;
			}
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
	sticky_weight_x10 = (__s32)sticky_ll;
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

		for (j = 0; j < ncols; j++) {
			char *name = header_fields[j];

			while (*name == ' ' || *name == '\t')
				name++;
			if (strcmp(name, og_feature_names18[i]) == 0) {
				found = j;
				break;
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
		__s32 weighted_score = 0;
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
		og_tier2_consensus(scores, clss, (__u32)expert_ll,
				   sticky_weight_x10, &weighted_score, &disagreement);
		tier2_class = weighted_score >= tier2_threshold ? 1U : 0U;

		fprintf(out, "%u,%u,%d,%u\n", (unsigned int)tier1_class,
			(unsigned int)tier2_class, (int)weighted_score,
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
