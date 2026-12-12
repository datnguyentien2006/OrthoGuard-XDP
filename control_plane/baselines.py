#!/usr/bin/env python3
"""Fair-comparison baseline trainers (Phase 3).

Vanilla-XDP: sklearn DecisionTreeClassifier(max_depth=8) on 12 ingress
features (Phase 1 format). AdvTrain-XDP: same trainer on training data
augmented with seeded problem-space-inspired perturbations of attack
rows. CostAware-Static: single CostAwareRobustTree (no cascade, no
orthogonal experts) exported in both vanilla and single-expert tier2
formats for ablation.
"""

import csv
import math

import numpy as np
from sklearn.tree import DecisionTreeClassifier

from ortho_trainer import (
    FEATURE_NAMES,
    CostAwareRobustTree,
    _clamp_score,
    _leaf_score,
    family_sample_weights,
)

FEATURES12 = FEATURE_NAMES[:12]


def _sklearn_nodes(clf):
    tree = clf.tree_
    nodes = []
    for i in range(tree.node_count):
        if tree.children_left[i] == -1:
            cls = int(np.argmax(tree.value[i][0]))
            nodes.append({"feature_id": 0, "is_leaf": 1,
                          "leaf_class": cls, "leaf_score": 0,
                          "left_child": 0, "right_child": 0,
                          "threshold": 0})
        else:
            nodes.append({
                "feature_id": int(tree.feature[i]), "is_leaf": 0,
                "leaf_class": 0, "leaf_score": 0,
                "left_child": int(tree.children_left[i]),
                "right_child": int(tree.children_right[i]),
                "threshold": int(math.floor(float(tree.threshold[i])))})
    return nodes


def write_vanilla_csv(nodes, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["node_id", "feature_id", "is_leaf", "leaf_class",
                    "left_child", "right_child", "threshold"])
        for i, nd in enumerate(nodes):
            if int(nd["is_leaf"]):
                w.writerow([i, 0, 1, int(nd["leaf_class"]), 0, 0, 0])
            else:
                w.writerow([i, int(nd["feature_id"]), 0,
                            int(nd["leaf_class"]),
                            int(nd["left_child"]), int(nd["right_child"]),
                            int(nd["threshold"])])


def write_tier2_csv(nodes_by_expert, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["expert_id", "node_id", "feature_id", "is_leaf",
                    "leaf_class", "leaf_score", "left_child",
                    "right_child", "threshold"])
        for e in sorted(nodes_by_expert.keys()):
            for i, nd in enumerate(nodes_by_expert[e]):
                if int(nd["is_leaf"]):
                    w.writerow([e, i, 0, 1, int(nd["leaf_class"]),
                                int(nd["leaf_score"]), 0, 0, 0])
                else:
                    w.writerow([e, i, int(nd["feature_id"]), 0,
                                int(nd["leaf_class"]),
                                int(nd["leaf_score"]),
                                int(nd["left_child"]),
                                int(nd["right_child"]),
                                int(nd["threshold"])])


def eval_vanilla_nodes(nodes, feat12):
    """Mirror Phase 1 og_eval_tree_array: max 8 visits, default 0."""
    if not nodes:
        return 0
    idx = 0
    for _ in range(8):
        if idx < 0 or idx >= len(nodes):
            return 0
        node = nodes[idx]
        if int(node.get("is_leaf", 0)):
            return int(node.get("leaf_class", 0))
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= 12:
            return 0
        if int(feat12[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return 0


def _train_accuracy_vanilla(nodes, X12, y):
    if len(y) == 0:
        return 0.0
    correct = 0
    for i in range(len(y)):
        if eval_vanilla_nodes(nodes, X12[i]) == int(y[i]):
            correct += 1
    return correct / float(len(y))


def train_vanilla(X12, y, families=None, sample_weight=None):
    X12 = np.asarray(X12, dtype=np.int64)
    y = np.asarray(y, dtype=np.int64).reshape(-1)
    weights = None
    if sample_weight is not None:
        weights = np.asarray(sample_weight, dtype=np.float64).reshape(-1)
        if len(weights) != len(y):
            raise ValueError("sample_weight length mismatch")
    elif families is not None:
        weights = family_sample_weights(families, y)
    clf = DecisionTreeClassifier(max_depth=8, random_state=42)
    if weights is not None:
        clf.fit(X12, y, sample_weight=weights)
    else:
        clf.fit(X12, y)
    nodes = _sklearn_nodes(clf)
    assert len(nodes) <= 512, "vanilla nodes exceed 512 budget"
    stats = {"node_count": int(len(nodes)),
             "depth": int(clf.tree_.max_depth),
             "weighted": bool(weights is not None),
             "train_accuracy": _train_accuracy_vanilla(nodes, X12, y)}
    return nodes, stats


def _augment_attack_row(row12, rng):
    # row12 order: pkt_count,byte_count,mean,min,max,duration,mean_iat,
    # min_iat,max_iat,syn,psh,ack (indices 0..11).
    r = [int(v) for v in row12]
    pkt = max(r[0], 1)
    pad = int(rng.integers(50, 601))
    r[1] = r[1] + pad * pkt            # byte_count
    r[4] = r[4] + pad                  # max_pkt_len
    r[2] = r[1] // pkt                 # mean_pkt_len recomputed
    f = float(rng.uniform(1.2, 4.0))   # timing jitter scale
    r[5] = int(r[5] * f)               # duration_us
    r[6] = int(r[6] * f)               # mean_iat_us
    r[7] = int(r[7] * f)               # min_iat_us
    r[8] = int(r[8] * f)               # max_iat_us
    if r[7] > r[6]:
        r[7] = r[6]
    if r[8] < r[6]:
        r[8] = r[6]
    d = int(rng.integers(0, 11))       # dummy small packets
    if d:
        r[0] = r[0] + d
        r[1] = r[1] + d * 64
        r[2] = r[1] // max(r[0], 1)
        if r[3] > 64:
            r[3] = 64
        if r[2] < r[3]:
            r[3] = r[2]
    return r


def train_advtrain(X12, y, seed=42, n_aug_per_attack=2, families=None, sample_weight=None):
    X12 = np.asarray(X12, dtype=np.int64)
    y = np.asarray(y, dtype=np.int64).reshape(-1)
    if families is not None:
        fams = [str(f) for f in list(families)]
        if len(fams) != len(y):
            raise ValueError("families/y length mismatch")
    else:
        fams = None
    orig_weights = None
    if sample_weight is not None:
        orig_weights = np.asarray(sample_weight, dtype=np.float64).reshape(-1)
        if len(orig_weights) != len(y):
            raise ValueError("sample_weight length mismatch")
    rng = np.random.default_rng(int(seed))
    aug_rows = []
    aug_fams = []
    aug_src_weights = []
    for i in range(len(y)):
        if int(y[i]) == 1:
            for _ in range(int(n_aug_per_attack)):
                aug_rows.append(_augment_attack_row(X12[i], rng))
                if fams is not None:
                    aug_fams.append(fams[i])
                if orig_weights is not None:
                    aug_src_weights.append(float(orig_weights[i]))
    if aug_rows:
        X_aug = np.array(aug_rows, dtype=np.int64)
        X_all = np.vstack([X12, X_aug])
        y_all = np.concatenate([y, np.ones(len(aug_rows), dtype=np.int64)])
    else:
        X_all, y_all = X12, y
    weights_all = None
    if orig_weights is not None:
        # Explicit weights: augmented rows inherit the source weight.
        if aug_rows:
            weights_all = np.concatenate(
                [orig_weights, np.asarray(aug_src_weights, dtype=np.float64)])
        else:
            weights_all = orig_weights
    elif fams is not None:
        # Augmented rows inherit the source family; weights are
        # computed over the AUGMENTED dataset (families_all, y_all).
        families_all = list(fams) + list(aug_fams)
        weights_all = family_sample_weights(families_all, y_all)
    clf = DecisionTreeClassifier(max_depth=8, random_state=42)
    if weights_all is not None:
        clf.fit(X_all, y_all, sample_weight=weights_all)
    else:
        clf.fit(X_all, y_all)
    nodes = _sklearn_nodes(clf)
    assert len(nodes) <= 512, "advtrain nodes exceed 512 budget"
    stats = {"node_count": int(len(nodes)),
             "depth": int(clf.tree_.max_depth),
             "weighted": bool(weights_all is not None),
             "n_augmented": int(len(aug_rows)),
             "train_accuracy_orig": _train_accuracy_vanilla(nodes, X12, y)}
    return nodes, stats


def train_costaware_static(X18, y, lam=1.5, families=None, sample_weight=None):
    X18 = np.asarray(X18, dtype=np.int64)
    y = np.asarray(y, dtype=np.int64).reshape(-1)
    weights = None
    if sample_weight is not None:
        weights = np.asarray(sample_weight, dtype=np.float64).reshape(-1)
        if len(weights) != len(y):
            raise ValueError("sample_weight length mismatch")
    elif families is not None:
        weights = family_sample_weights(families, y)
    weighted = weights is not None
    tree = CostAwareRobustTree(max_depth_edges=7,
                               allowed_features=list(range(18)),
                               lam=float(lam), robust=True,
                               min_gain=0.001, min_samples_leaf=5,
                               max_nodes=512)
    tree.fit(X18, y, sample_weight=weights)
    vanilla_nodes = []
    tier2_nodes = []
    for nd in tree.nodes_:
        n = int(nd["n"])
        na = int(nd["n_attack"])
        if weighted:
            wn = float(nd.get("w_n", float(n)))
            wa = float(nd.get("w_attack", float(na)))
            p = (wa / wn) if wn > 0 else 0.0
        else:
            p = (na / float(n)) if n else 0.0
        if int(nd["is_leaf"]):
            cls = 1 if p > 0.5 else 0
            sc = _clamp_score(_leaf_score(p))
            vanilla_nodes.append({"feature_id": 0, "is_leaf": 1,
                                  "leaf_class": cls, "leaf_score": sc,
                                  "left_child": 0, "right_child": 0,
                                  "threshold": 0})
            tier2_nodes.append({"feature_id": 0, "is_leaf": 1,
                                "leaf_class": cls, "leaf_score": sc,
                                "left_child": 0, "right_child": 0,
                                "threshold": 0})
        else:
            vanilla_nodes.append({"feature_id": int(nd["feature_id"]),
                                  "is_leaf": 0, "leaf_class": 0,
                                  "leaf_score": 0,
                                  "left_child": int(nd["left_child"]),
                                  "right_child": int(nd["right_child"]),
                                  "threshold": int(nd["threshold"])})
            tier2_nodes.append({"feature_id": int(nd["feature_id"]),
                                "is_leaf": 0, "leaf_class": 0,
                                "leaf_score": 0,
                                "left_child": int(nd["left_child"]),
                                "right_child": int(nd["right_child"]),
                                "threshold": int(nd["threshold"])})
    stats = {"node_count": int(len(vanilla_nodes)),
             "weighted": bool(weighted),
             "depth_edges": int(tree.depth_edges_)}
    return vanilla_nodes, {0: tier2_nodes}, stats
