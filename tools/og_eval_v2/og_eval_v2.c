/* SPDX-License-Identifier: GPL-2.0 */
/*
 * og_eval_v2 - exact integer reference inference for exported OGM2 models.
 *
 * Reads a model binary (layout: common/og_model_v2_abi.h) and extractor
 * CSV rows on stdin, prints "flow_id,stage,score" per row. Every score
 * is computed with pure 32-bit integer math - the same numbers the
 * Python reference produces.
 *
 * Build: gcc -O3 -std=c11 -Wall -Wextra -Werror og_eval_v2.c -o og_eval_v2
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "og_model_v2_abi.h"

static struct og_model_node nodes[OG_MAX_TREES][OG_MAX_NODES_PER_TREE];
static unsigned int tree_nnodes[OG_MAX_TREES];
static unsigned int n_units;
static unsigned int score_shift;
static unsigned int kind;
static struct og_mlp_layer mlp[OG_MLP_MAX_LAYERS];
static int mlp_mean_q4[OG_MLP_MAX_IN];
static int mlp_inv_std_q8[OG_MLP_MAX_IN];
static unsigned int mlp_n_in;

static unsigned int rd_u32(FILE *f)
{
	unsigned char b[4];

	if (fread(b, 1, 4, f) != 4) {
		fprintf(stderr, "og_eval_v2: truncated model\n");
		exit(2);
	}
	return (unsigned int)b[0] | ((unsigned int)b[1] << 8) |
	       ((unsigned int)b[2] << 16) | ((unsigned int)b[3] << 24);
}

static int rd_i32(FILE *f)
{
	return (int)rd_u32(f);
}

static int rd_i8(FILE *f)
{
	signed char c;

	if (fread(&c, 1, 1, f) != 1) {
		fprintf(stderr, "og_eval_v2: truncated model\n");
		exit(2);
	}
	return c;
}

static void load_model(const char *path)
{
	FILE *f = fopen(path, "rb");
	unsigned int t, i;

	if (!f) {
		fprintf(stderr, "og_eval_v2: cannot open %s\n", path);
		exit(2);
	}
	if (rd_u32(f) != OG_MODEL_MAGIC) {
		fprintf(stderr, "og_eval_v2: bad magic\n");
		exit(2);
	}
	kind = rd_u32(f);
	n_units = rd_u32(f);
	score_shift = rd_u32(f);
	(void)score_shift;
	if (kind == OG_MODEL_KIND_GBDT) {
		if (n_units > OG_MAX_TREES)
			exit(2);
		for (t = 0; t < n_units; t++) {
			tree_nnodes[t] = rd_u32(f);
			if (tree_nnodes[t] > OG_MAX_NODES_PER_TREE)
				exit(2);
			for (i = 0; i < tree_nnodes[t]; i++) {
				nodes[t][i].feature = rd_i32(f);
				nodes[t][i].threshold = rd_i32(f);
				nodes[t][i].left = rd_i32(f);
				nodes[t][i].right = rd_i32(f);
				nodes[t][i].leaf_score = rd_i32(f);
			}
		}
	} else if (kind == OG_MODEL_KIND_MLP) {
		unsigned int l, o;

		if (n_units > OG_MLP_MAX_LAYERS)
			exit(2);
		mlp_n_in = rd_u32(f);
		if (mlp_n_in > OG_MLP_MAX_IN)
			exit(2);
		for (i = 0; i < mlp_n_in; i++)
			mlp_mean_q4[i] = rd_i32(f);
		for (i = 0; i < mlp_n_in; i++)
			mlp_inv_std_q8[i] = rd_i32(f);
		for (l = 0; l < n_units; l++) {
			mlp[l].in_dim = rd_u32(f);
			mlp[l].out_dim = rd_u32(f);
			mlp[l].shift = rd_i32(f);
			if (mlp[l].in_dim > OG_MLP_MAX_IN ||
			    mlp[l].out_dim > OG_MLP_MAX_OUT)
				exit(2);
			for (o = 0; o < mlp[l].out_dim; o++)
				for (i = 0; i < mlp[l].in_dim; i++)
					mlp[l].weights[o][i] = (signed char)rd_i8(f);
			for (o = 0; o < mlp[l].out_dim; o++)
				mlp[l].bias[o] = rd_i32(f);
		}
	} else {
		exit(2);
	}
	fclose(f);
}

static int eval_gbdt(const int *x)
{
	int total = 0;
	unsigned int t;

	for (t = 0; t < n_units; t++) {
		int i = 0;

		while (nodes[t][i].feature >= 0)
			i = x[nodes[t][i].feature] <= nodes[t][i].threshold
			    ? nodes[t][i].left : nodes[t][i].right;
		total += nodes[t][i].leaf_score;
	}
	return total;
}

static int eval_mlp(const int *x)
{
	int act[OG_MLP_MAX_IN];
	int next[OG_MLP_MAX_OUT];
	unsigned int l, o, i;
	int n_in = (int)mlp_n_in;

	for (i = 0; i < (unsigned int)n_in; i++) {
		int q = (((int)og_v2_ilog2_q4((unsigned int)x[i])
			  - mlp_mean_q4[i]) * mlp_inv_std_q8[i]) >> 8;

		if (q < -127)
			q = -127;
		if (q > 127)
			q = 127;
		act[i] = q;
	}
	for (l = 0; l < n_units; l++) {
		for (o = 0; o < mlp[l].out_dim; o++) {
			int acc = mlp[l].bias[o];

			for (i = 0; i < mlp[l].in_dim; i++)
				acc += (int)mlp[l].weights[o][i] * act[i];
			acc >>= mlp[l].shift;
			if (l + 1 != n_units && acc < 0)
				acc = 0;
			next[o] = acc;
		}
		for (o = 0; o < mlp[l].out_dim; o++)
			act[o] = next[o];
	}
	return act[0];
}

int main(int argc, char **argv)
{
	char line[65536];
	int feats[OG_NUM_FEATURES_V2];

	if (argc < 2) {
		fprintf(stderr, "usage: %s model.bin < extractor.csv\n", argv[0]);
		return 2;
	}
	load_model(argv[1]);
	if (!fgets(line, sizeof(line), stdin))
		return 2; /* header */
	while (fgets(line, sizeof(line), stdin)) {
		char *fields[64];
		int nf = 0;
		char *tok = strtok(line, ",");
		int score;

		while (tok && nf < 64) {
			fields[nf++] = tok;
			tok = strtok(NULL, ",");
		}
		if (nf < 43)
			continue;
		for (int i = 0; i < OG_NUM_FEATURES_V2; i++)
			feats[i] = atoi(fields[13 + i]);
		score = kind == OG_MODEL_KIND_GBDT ? eval_gbdt(feats)
						  : eval_mlp(feats);
		printf("%s,%s,%d\n", fields[2], fields[11], score);
	}
	return 0;
}
