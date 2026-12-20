/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OrthoGuard-XDP v2 exported-model ABI (integer-only inference).
 *
 * Shared by the Python exporter (control_plane/v2/distill/export.py,
 * which writes the flat binary), the C reference evaluator
 * (tools/og_eval_v2/og_eval_v2.c) and future XDP data-plane code.
 *
 * Every score is an integer: leaf scores are logits scaled by
 * (1 << score_shift) with score_shift = 10 (x1024). No floats are used
 * anywhere at inference time.
 *
 * This header is independent of og_abi_v2.h / og_features_v2.h: it
 * adds no feature and changes no ABI hash.
 */
#ifndef OG_MODEL_V2_ABI_H
#define OG_MODEL_V2_ABI_H

#define OG_MODEL_MAGIC 0x324D474Fu /* "OGM2" little-endian */
#define OG_MODEL_KIND_GBDT 0u
#define OG_MODEL_KIND_MLP 1u

#define OG_NUM_FEATURES_V2 30
#define OG_MAX_NODES_PER_TREE 127
#define OG_MAX_TREES 24
#define OG_MLP_MAX_LAYERS 3
#define OG_MLP_MAX_IN 30
#define OG_MLP_MAX_OUT 16
#define OG_SCORE_SHIFT 10

/* One GBDT node. feature < 0 marks a leaf (threshold/children unused). */
struct og_model_node {
	int feature;
	int threshold;
	int left;
	int right;
	int leaf_score;
};

struct og_model_tree {
	unsigned int n_nodes;
	unsigned int root;
	struct og_model_node nodes[OG_MAX_NODES_PER_TREE];
};

struct og_model_gbdt {
	unsigned int n_trees;
	unsigned int score_shift;
	struct og_model_tree trees[OG_MAX_TREES];
};

/* One quantized dense layer: y = ((W_int8 . x_int8) + bias) >> shift. */
struct og_mlp_layer {
	unsigned int in_dim;
	unsigned int out_dim;
	int shift;
	signed char weights[OG_MLP_MAX_OUT][OG_MLP_MAX_IN];
	int bias[OG_MLP_MAX_OUT];
};

struct og_model_mlp {
	unsigned int n_layers;
	unsigned int n_in;
	int xmax[OG_MLP_MAX_IN]; /* exact fixed-point input normalization */
	struct og_mlp_layer layers[OG_MLP_MAX_LAYERS];
};

/* Flat binary file layout (little-endian, written by export.py):
 *   u32 magic, u32 kind, u32 n_units, u32 score_shift
 *   GBDT: per tree: u32 n_nodes, then per node:
 *         i32 feature, i32 threshold, i32 left, i32 right, i32 leaf_score
 *   MLP : u32 n_in, i32 xmax[n_in], then per layer: u32 in, u32 out,
 *         i32 shift, i8 weights[out][in] (row-major), i32 bias[out]
 *         with x_q = clamp((x*127 + xmax/2) / xmax, -127, 127)
 */
struct og_model_file_header {
	unsigned int magic;
	unsigned int kind;
	unsigned int n_units;
	unsigned int score_shift;
};

#endif /* OG_MODEL_V2_ABI_H */
