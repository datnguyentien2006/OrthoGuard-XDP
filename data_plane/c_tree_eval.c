/*
 * OrthoGuard-XDP offline decision-tree evaluator.
 *
 * Usage: c_tree_eval <model.csv> <flows.csv> <out.csv>
 *
 * model.csv contract:
 *   header node_id,feature_id,is_leaf,leaf_class,left_child,right_child,threshold
 *   rows in flat node order (node_id sequential from 0); threshold is an
 *   integer. The node_id value is parsed but otherwise ignored; row
 *   order defines the node indices passed to og_eval_tree_array.
 *
 * flows.csv contract:
 *   header src_ip,dst_ip,src_port,dst_port,proto,pkt_count,byte_count,
 *   mean_pkt_len,min_pkt_len,max_pkt_len,duration_us,mean_iat_us,
 *   min_iat_us,max_iat_us,syn_cnt,psh_cnt,ack_cnt,verdict,eval_count
 *   Columns are located by header name, so column order may vary; the
 *   12 feature columns are matched by name exactly.
 *
 * out.csv: header "pred_class", then one integer leaf_class per input
 * data row, in input order.
 *
 * This tool is the userspace twin of the BPF evaluator in
 * vanilla_xdp.bpf.c (shared logic in common_defs.h). Traversal uses
 * og_eval_tree_array from common_defs.h, bounded by VANILLA_MAX_DEPTH
 * (== OG_MAX_TREE_DEPTH == 12 node visits: the root plus up to 11
 * descents along a path, which supports depth-10 trees) -- the same
 * 12-visit bound as the vanilla BPF loop, enforced by the static
 * asserts below. Exit status is non-zero on any parse error.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common_defs.h"

_Static_assert(VANILLA_MAX_DEPTH == 12, "VANILLA_MAX_DEPTH must be 12 node visits");
_Static_assert(OG_MAX_TREE_DEPTH == 12, "OG_MAX_TREE_DEPTH must be 12 node visits");

#define OG_MAX_COLUMNS 64
#define OG_COLUMN_NAME_MAX 64
#define OG_LINE_MAX 2048

static const char *const og_feature_names[OG_NUM_FEATURES] = {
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
};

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
 * Split a CSV line in place; returns field count or -1 on overflow.
 * Manual comma split (no tokenizer) so empty fields are preserved:
 * every comma starts a new field, including a trailing empty one.
 * An empty numeric field is then rejected by og_parse_ll_field
 * instead of silently shifting later values left.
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

static int og_parse_model(const char *path, struct dt_node *nodes,
			  int max_nodes, int *out_num)
{
	FILE *f;
	char line[OG_LINE_MAX];
	int lineno = 0;
	int num = 0;
	int first_line = 1;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "c_tree_eval: cannot open model '%s': %s\n",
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
				"c_tree_eval: %s:%d: expected 7 model fields\n",
				path, lineno);
			fclose(f);
			return -1;
		}
		for (i = 0; i < 7; i++) {
			if (og_parse_ll_field(fields[i], &vals[i]) != 0) {
				fprintf(stderr,
					"c_tree_eval: %s:%d: bad integer field '%s'\n",
					path, lineno, fields[i]);
				fclose(f);
				return -1;
			}
		}
		if (num >= max_nodes) {
			fprintf(stderr,
				"c_tree_eval: %s:%d: more than %d tree nodes\n",
				path, lineno, max_nodes);
			fclose(f);
			return -1;
		}
		if (vals[1] < 0 || vals[1] > 65535 || vals[2] < 0 ||
		    vals[2] > 255 || vals[3] < 0 || vals[3] > 255 ||
		    vals[4] < 0 || vals[4] > 65535 || vals[5] < 0 ||
		    vals[5] > 65535) {
			fprintf(stderr,
				"c_tree_eval: %s:%d: model field out of range\n",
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
		fprintf(stderr, "c_tree_eval: error reading model '%s': %s\n",
			path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);

	if (num == 0) {
		fprintf(stderr, "c_tree_eval: model '%s' has no node rows\n",
			path);
		return -1;
	}

	*out_num = num;
	return 0;
}

int main(int argc, char **argv)
{
	const char *model_path;
	const char *flows_path;
	const char *out_path;
	struct dt_node nodes[OG_MAX_TREE_NODES];
	int num_nodes = 0;
	FILE *flows;
	FILE *out;
	char line[OG_LINE_MAX];
	char *header_fields[OG_MAX_COLUMNS];
	int column_index[OG_NUM_FEATURES];
	int ncols = 0;
	int i;

	if (argc != 4) {
		fprintf(stderr,
			"usage: %s <model.csv> <flows.csv> <out.csv>\n",
			argv[0]);
		return 2;
	}
	model_path = argv[1];
	flows_path = argv[2];
	out_path = argv[3];

	if (og_parse_model(model_path, nodes, OG_MAX_TREE_NODES,
			   &num_nodes) != 0)
		return 1;

	flows = fopen(flows_path, "r");
	if (!flows) {
		fprintf(stderr, "c_tree_eval: cannot open flows '%s': %s\n",
			flows_path, strerror(errno));
		return 1;
	}

	if (fgets(line, sizeof(line), flows) == NULL) {
		fprintf(stderr, "c_tree_eval: flows '%s' is empty\n",
			flows_path);
		fclose(flows);
		return 1;
	}
	og_strip_eol(line);
	ncols = og_split_csv(line, header_fields, OG_MAX_COLUMNS);
	if (ncols <= 0) {
		fprintf(stderr,
			"c_tree_eval: flows '%s' has a bad header row\n",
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
			if (strcmp(name, og_feature_names[i]) == 0) {
				found = j;
				break;
			}
		}
		if (found < 0) {
			fprintf(stderr,
				"c_tree_eval: flows header is missing feature column '%s'\n",
				og_feature_names[i]);
			fclose(flows);
			return 1;
		}
		column_index[i] = found;
	}

	out = fopen(out_path, "w");
	if (!out) {
		fprintf(stderr, "c_tree_eval: cannot open output '%s': %s\n",
			out_path, strerror(errno));
		fclose(flows);
		return 1;
	}
	fprintf(out, "pred_class\n");

	while (fgets(line, sizeof(line), flows) != NULL) {
		char *fields[OG_MAX_COLUMNS];
		__s64 feat[12];
		int nfields;
		int errors = 0;

		og_strip_eol(line);
		if (line[0] == '\0')
			continue;

		nfields = og_split_csv(line, fields, OG_MAX_COLUMNS);
		if (nfields <= 0) {
			fprintf(stderr, "c_tree_eval: bad flows row\n");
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
		if (errors) {
			fprintf(stderr,
				"c_tree_eval: non-integer or missing feature value in flows row\n");
			fclose(out);
			fclose(flows);
			return 1;
		}

		fprintf(out, "%u\n",
			(unsigned int)og_eval_tree_array(feat, nodes,
							 (__u32)num_nodes));
	}

	if (ferror(flows)) {
		fprintf(stderr, "c_tree_eval: error reading flows '%s': %s\n",
			flows_path, strerror(errno));
		fclose(out);
		fclose(flows);
		return 1;
	}
	if (fclose(out) != 0) {
		fprintf(stderr,
			"c_tree_eval: cannot finish output '%s': %s\n",
			out_path, strerror(errno));
		fclose(flows);
		return 1;
	}
	fclose(flows);
	return 0;
}
