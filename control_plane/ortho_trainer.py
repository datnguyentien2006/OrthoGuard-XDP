#!/usr/bin/env python3
"""Cost-aware & quantization-aware orthogonal tree trainer (Phase 3).

Integer-only training aligned with data_plane/og_common.h: 18 features,
Tier-1 max 4 node visits (default UNCERTAIN), Tier-2 max 10 visits per
expert (exhaustion score 0 / class 0), sticky-weighted consensus with
trunc-toward-zero division by 10.

Robust split scoring: for a candidate split (j, tau) with children
left = x_j <= tau / right = x_j > tau, the benign side is the child
with higher clean benign purity (ties -> left). Attack samples that
could perturb across tau INTO the benign side are pessimistically
counted there: if benign is right, attacks in (tau-eps_up, tau] move
right; if benign is left, attacks in (tau, tau+eps_down] move left.
Score(j,tau) = dG_rob(j,tau) * cost_j**lam, dG_rob from Gini impurity
of pessimistic child counts vs the clean parent Gini.
"""

import csv
import math

import numpy as np

FEATURE_NAMES = [
    "pkt_count", "byte_count", "mean_pkt_len", "min_pkt_len",
    "max_pkt_len", "duration_us", "mean_iat_us", "min_iat_us",
    "max_iat_us", "syn_cnt", "psh_cnt", "ack_cnt", "pkt_len_span",
    "iat_span_us", "small_pkt_cnt", "srv_pkts", "srv_bytes",
    "asym_ratio_x100",
]
FEATURE_INDEX = {name: i for i, name in enumerate(FEATURE_NAMES)}
NUM_FEATURES = 18

# Manipulation costs in (0,1]: low = trivially padded/delayed by an
# attacker, high = server-coupled bidirectional invariants.
FEATURE_COST = {
    "mean_pkt_len": 0.30, "min_pkt_len": 0.25, "max_pkt_len": 0.35,
    "min_iat_us": 0.30, "max_iat_us": 0.35, "pkt_count": 0.60,
    "byte_count": 0.65, "duration_us": 0.60, "mean_iat_us": 0.65,
    "pkt_len_span": 0.60, "iat_span_us": 0.65, "small_pkt_cnt": 0.70,
    "syn_cnt": 0.55, "psh_cnt": 0.60, "ack_cnt": 0.55,
    "srv_pkts": 0.95, "srv_bytes": 1.00, "asym_ratio_x100": 0.95,
}
COST_BY_INDEX = [FEATURE_COST[name] for name in FEATURE_NAMES]

# Asymmetric one-sided perturbation budgets (eps_up, eps_down) int64
# units of each feature. Upward (padding/delaying/dummy packets) is
# cheap for most ingress features; downward is limited by minimum
# functional payloads; server replies (srv_*) cannot be forged.
EPSILON = {
    "mean_pkt_len": (600, 40), "min_pkt_len": (300, 0),
    "max_pkt_len": (600, 40), "min_iat_us": (100000, 1000),
    "max_iat_us": (200000, 5000), "pkt_count": (50, 0),
    "byte_count": (200000, 0), "duration_us": (2000000, 5000),
    "mean_iat_us": (100000, 1000), "pkt_len_span": (600, 40),
    "iat_span_us": (200000, 1000), "small_pkt_cnt": (50, 0),
    "syn_cnt": (50, 0), "psh_cnt": (50, 0), "ack_cnt": (50, 0),
    "srv_pkts": (0, 0), "srv_bytes": (0, 0),
    "asym_ratio_x100": (10000, 0),
}
EPS_UP = [EPSILON[name][0] for name in FEATURE_NAMES]
EPS_DOWN = [EPSILON[name][1] for name in FEATURE_NAMES]

TIER1_MAX_VISITS = 4
TIER2_MAX_VISITS = 10
TIER1_P_BENIGN = 0.97
TIER1_P_ATTACK = 0.97
TIER1_N_MIN = 20


def _gini(n, n1):
    if n <= 0:
        return 0.0
    p = n1 / float(n)
    return 2.0 * p * (1.0 - p)


def _round_half_away(x):
    if x >= 0:
        return int(math.floor(x + 0.5))
    return -int(math.floor(-x + 0.5))


def _clamp_score(score):
    return max(-100, min(100, int(score)))


def _leaf_score(p_attack):
    return _clamp_score(_round_half_away((2.0 * p_attack - 1.0) * 100.0))


def _trunc_div10(total):
    total = int(total)
    if total >= 0:
        return total // 10
    return -((-total) // 10)


def _best_split(X, y, allowed, lam, robust, min_samples_leaf):
    n = len(y)
    if n == 0:
        return None
    total1 = int(y.sum())
    parent_gini = _gini(n, total1)
    best = None  # (score, gain, feature, tau)
    atk_all = np.sort(X[y == 1]) if total1 > 0 else None
    for j in sorted(allowed):
        vals = X[:, j]
        order = np.argsort(vals, kind="mergesort")
        sv = vals[order]
        sy = y[order].astype(np.int64)
        cum1 = np.cumsum(sy)
        bounds = np.nonzero(sv[:-1] < sv[1:])[0]
        if len(bounds) == 0:
            continue
        left_n = (bounds + 1).astype(np.float64)
        left1 = cum1[bounds].astype(np.float64)
        right_n = float(n) - left_n
        right1 = float(total1) - left1
        valid = (left_n >= min_samples_leaf) & (right_n >= min_samples_leaf)
        if not np.any(valid):
            continue
        taus = sv[bounds].astype(np.int64)
        if robust and total1 > 0:
            atk = np.sort(X[y == 1, j].astype(np.int64))
            eps_up = EPS_UP[j]
            eps_down = EPS_DOWN[j]
            moved_from_left = (
                np.searchsorted(atk, taus, side="right")
                - np.searchsorted(atk, taus - eps_up, side="right"))
            moved_from_right = (
                np.searchsorted(atk, taus + eps_down, side="right")
                - np.searchsorted(atk, taus, side="right"))
            benign_purity_left = (left_n - left1) / np.maximum(left_n, 1)
            benign_purity_right = (right_n - right1) / np.maximum(right_n, 1)
            benign_is_right = benign_purity_right > benign_purity_left
            left1_p = np.where(benign_is_right,
                               left1 - moved_from_left,
                               left1 + moved_from_right)
            left1_p = np.clip(left1_p, 0, left_n)
        else:
            left1_p = left1
        right1_p = float(total1) - left1_p
        # Gini per child (vectorized).
        def _gini_arr(nn, n1):
            p = np.where(nn > 0, n1 / np.maximum(nn, 1), 0.0)
            return 2.0 * p * (1.0 - p)
        gl = _gini_arr(left_n, left1_p)
        gr = _gini_arr(right_n, right1_p)
        weighted = (left_n * gl + right_n * gr) / float(n)
        gain = parent_gini - weighted
        score = gain * (COST_BY_INDEX[j] ** lam)
        score = np.where(valid, score, -np.inf)
        k = int(np.argmax(score))
        if not np.isfinite(score[k]):
            continue
        cand = (float(score[k]), float(gain[k]), int(j), int(taus[k]))
        if best is None or cand[0] > best[0] + 1e-12:
            best = cand
    return best


class CostAwareRobustTree:
    """Integer decision tree with cost-aware robust split scoring."""

    def __init__(self, max_depth_edges=3, allowed_features=None, lam=1.5,
                 robust=True, min_gain=0.001, min_samples_leaf=5,
                 min_samples_split=10, max_nodes=1024):
        self.max_depth_edges = int(max_depth_edges)
        self.allowed_features = (list(range(NUM_FEATURES))
                                 if allowed_features is None
                                 else list(allowed_features))
        self.lam = float(lam)
        self.robust = bool(robust)
        self.min_gain = float(min_gain)
        self.min_samples_leaf = int(min_samples_leaf)
        self.min_samples_split = int(min_samples_split)
        self.max_nodes = int(max_nodes)
        self.nodes_ = []
        self.depth_edges_ = 0
        self.n_nodes_ = 0

    def fit(self, X, y):
        X = np.asarray(X, dtype=np.int64)
        y = np.asarray(y, dtype=np.int64).reshape(-1)
        if X.ndim != 2 or X.shape[1] != NUM_FEATURES:
            raise ValueError("X must have shape (n, 18)")
        if len(y) != len(X) or len(y) == 0:
            raise ValueError("X/y length mismatch or empty")
        counter = [0]

        def build(Xs, ys, depth, pre_counted=False):
            if not pre_counted:
                counter[0] += 1
            node = {"feature_id": 0, "is_leaf": 1, "threshold": 0,
                    "left": None, "right": None,
                    "n": int(len(ys)), "n_attack": int(ys.sum())}
            if (depth >= self.max_depth_edges
                    or len(ys) < self.min_samples_split
                    or counter[0] + 2 > self.max_nodes
                    or len(np.unique(ys)) < 2):
                return node
            best = _best_split(Xs, ys, self.allowed_features, self.lam,
                               self.robust, self.min_samples_leaf)
            if best is None or best[1] < self.min_gain:
                return node
            _, _, j, tau = best
            left_mask = Xs[:, j] <= tau
            if left_mask.sum() < self.min_samples_leaf or \
                    (~left_mask).sum() < self.min_samples_leaf:
                return node
            node["is_leaf"] = 0
            node["feature_id"] = int(j)
            node["threshold"] = int(tau)
            # Reserve both children against the budget up front so
            # max_nodes is a hard cap even when the left subtree is deep.
            counter[0] += 2
            node["left"] = build(Xs[left_mask], ys[left_mask], depth + 1, pre_counted=True)
            node["right"] = build(Xs[~left_mask], ys[~left_mask], depth + 1, pre_counted=True)
            return node

        nested = build(X, y, 0)
        flat = []

        def flatten(nd):
            idx = len(flat)
            flat.append({"feature_id": int(nd["feature_id"]),
                         "is_leaf": int(nd["is_leaf"]),
                         "leaf_class": 0, "leaf_score": 0,
                         "left_child": 0, "right_child": 0,
                         "threshold": int(nd["threshold"]),
                         "n": int(nd["n"]),
                         "n_attack": int(nd["n_attack"])})
            if not nd["is_leaf"]:
                li = flatten(nd["left"])
                ri = flatten(nd["right"])
                flat[idx]["left_child"] = int(li)
                flat[idx]["right_child"] = int(ri)
            return idx

        flatten(nested)
        self.nodes_ = flat
        self.n_nodes_ = len(flat)
        self.depth_edges_ = self._depth(nested)
        return self

    @staticmethod
    def _depth(nd):
        if nd["is_leaf"]:
            return 0
        return 1 + max(CostAwareRobustTree._depth(nd["left"]),
                       CostAwareRobustTree._depth(nd["right"]))


def eval_tier1_nodes(nodes, feat):
    """Mirror og_tier1_eval_array: max 4 visits, default 2."""
    if not nodes:
        return 2
    idx = 0
    for _ in range(TIER1_MAX_VISITS):
        if idx < 0 or idx >= len(nodes):
            return 2
        node = nodes[idx]
        if int(node.get("is_leaf", 0)):
            c = int(node.get("leaf_class", 2))
            return c if 0 <= c <= 2 else 2
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= NUM_FEATURES:
            return 2
        if int(feat[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return 2


def eval_tier2_expert_nodes(nodes, feat):
    """Mirror og_tier2_eval_array for one expert: max 10 visits."""
    if not nodes:
        return (0, 0)
    idx = 0
    for _ in range(TIER2_MAX_VISITS):
        if idx < 0 or idx >= len(nodes):
            return (0, 0)
        node = nodes[idx]
        if int(node.get("is_leaf", 0)):
            cls = 1 if int(node.get("leaf_class", 0)) else 0
            return (_clamp_score(int(node.get("leaf_score", 0))), cls)
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= NUM_FEATURES:
            return (0, 0)
        if int(feat[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return (0, 0)


def eval_tier2_all(nodes_by_expert, feat, expert_id, sticky=20, threshold=0):
    scores = []
    clss = []
    for e in range(3):
        nodes = nodes_by_expert.get(e) if nodes_by_expert else None
        if nodes:
            s, c = eval_tier2_expert_nodes(nodes, feat)
        else:
            s, c = (0, 0)
        scores.append(int(s))
        clss.append(int(c))
    weights = [10, 10, 10]
    if expert_id in (0, 1, 2):
        weights[int(expert_id)] = int(sticky)
    total = sum(w * s for w, s in zip(weights, scores))
    weighted = _trunc_div10(total)
    disagree = 1 if not (clss[0] == clss[1] == clss[2]) else 0
    return {"weighted_score": int(weighted),
            "is_attack": 1 if weighted >= int(threshold) else 0,
            "disagreement_flag": int(disagree),
            "expert_scores": scores, "expert_classes": clss}


def predict_cascade_nodes(tier1_nodes, tier2_by_expert, feat, expert_id,
                          sticky=20, threshold=0):
    t1 = eval_tier1_nodes(tier1_nodes, feat)
    if t1 == 0:
        return (t1, 0, None, 0)
    if t1 == 1:
        return (t1, 1, None, 0)
    soft = eval_tier2_all(tier2_by_expert, feat, expert_id, sticky, threshold)
    return (t1, int(soft["is_attack"]), int(soft["weighted_score"]),
            int(soft["disagreement_flag"]))


def _parse_int_field(text, ctx):
    t = str(text).strip()
    if t == "":
        raise ValueError("empty integer field in %s" % ctx)
    return int(t)


def load_tier1_nodes(path):
    nodes = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        need = {"feature_id", "is_leaf", "leaf_class", "left_child",
                "right_child", "threshold"}
        if reader.fieldnames is None or not need.issubset(set(reader.fieldnames)):
            raise ValueError("tier1 csv missing columns: %s" % path)
        for row in reader:
            nodes.append({
                "feature_id": _parse_int_field(row["feature_id"], path),
                "is_leaf": _parse_int_field(row["is_leaf"], path),
                "leaf_class": _parse_int_field(row["leaf_class"], path),
                "leaf_score": 0,
                "left_child": _parse_int_field(row["left_child"], path),
                "right_child": _parse_int_field(row["right_child"], path),
                "threshold": _parse_int_field(row["threshold"], path),
            })
    return nodes


def load_tier2_nodes(path):
    by_expert = {0: [], 1: [], 2: []}
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        need = {"expert_id", "node_id", "feature_id", "is_leaf",
                "leaf_class", "leaf_score", "left_child", "right_child",
                "threshold"}
        if reader.fieldnames is None or not need.issubset(set(reader.fieldnames)):
            raise ValueError("tier2 csv missing columns: %s" % path)
        for row in reader:
            e = _parse_int_field(row["expert_id"], path)
            if e not in (0, 1, 2):
                raise ValueError("bad expert_id in %s" % path)
            by_expert[e].append({
                "feature_id": _parse_int_field(row["feature_id"], path),
                "is_leaf": _parse_int_field(row["is_leaf"], path),
                "leaf_class": _parse_int_field(row["leaf_class"], path),
                "leaf_score": _parse_int_field(row["leaf_score"], path),
                "left_child": _parse_int_field(row["left_child"], path),
                "right_child": _parse_int_field(row["right_child"], path),
                "threshold": _parse_int_field(row["threshold"], path),
            })
    return by_expert


def load_flows_csv(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ValueError("empty flows csv: %s" % path)
        missing = [n for n in FEATURE_NAMES if n not in reader.fieldnames]
        if missing:
            raise ValueError("flows csv %s missing features %s" % (path, missing))
        for row in reader:
            rows.append(row)
    X = np.zeros((len(rows), NUM_FEATURES), dtype=np.int64)
    for i, row in enumerate(rows):
        for j, name in enumerate(FEATURE_NAMES):
            X[i, j] = _parse_int_field(row[name], "%s row %d" % (path, i))
    y = None
    if rows and "label" in rows[0]:
        y = np.array([_parse_int_field(r["label"], path) for r in rows],
                     dtype=np.int64)
    return X, y, rows


class OrthoGuardTrainer:
    def __init__(self, bidir=True, lam=1.5, min_gain=0.001,
                 tier1_min_samples_leaf=5):
        self.bidir = bool(bidir)
        self.lam = float(lam)
        self.min_gain = float(min_gain)
        self.tier1_min_samples_leaf = int(tier1_min_samples_leaf)
        self.tier1_tree = None
        self.expert_trees = []
        self.tier1_nodes = []
        self.tier2_by_expert = {0: [], 1: [], 2: []}
        self.stats_ = {}

    def _expert_subsets(self):
        e2 = [9, 10, 11, 14, 15, 16, 17] if self.bidir else [9, 10, 11, 14, 12, 13]
        return [[0, 1, 2, 3, 4, 12], [5, 6, 7, 8, 13, 0], e2]

    def fit(self, X, y, expert_ids=None):
        X = np.asarray(X, dtype=np.int64).copy()
        y = np.asarray(y, dtype=np.int64).reshape(-1)
        if X.ndim != 2 or X.shape[1] != NUM_FEATURES:
            raise ValueError("X must have shape (n, 18)")
        if not self.bidir:
            X[:, 15] = 0
            X[:, 16] = 0
            X[:, 17] = 0
        # Tier 1 (max 3 edges = 4 visits, eval bound in BPF).
        t1 = CostAwareRobustTree(
            max_depth_edges=3, allowed_features=list(range(NUM_FEATURES)),
            lam=self.lam, robust=True, min_gain=self.min_gain,
            min_samples_leaf=self.tier1_min_samples_leaf, max_nodes=32)
        t1.fit(X, y)
        for node in t1.nodes_:
            if int(node["is_leaf"]):
                n = int(node["n"])
                na = int(node["n_attack"])
                p_atk = (na / float(n)) if n else 0.0
                p_ben = 1.0 - p_atk
                if p_ben >= TIER1_P_BENIGN and n >= TIER1_N_MIN:
                    node["leaf_class"] = 0
                elif p_atk >= TIER1_P_ATTACK and n >= TIER1_N_MIN:
                    node["leaf_class"] = 1
                else:
                    node["leaf_class"] = 2
            else:
                node["leaf_class"] = 0
        self.tier1_tree = t1
        self.tier1_nodes = t1.nodes_
        # Tier 2 experts (max 9 edges = 10 visits).
        self.expert_trees = []
        self.tier2_by_expert = {0: [], 1: [], 2: []}
        for e, subset in enumerate(self._expert_subsets()):
            # Train on the full 18-feature matrix restricted to the
            # expert subset (global feature ids; no slicing/remap).
            tree = CostAwareRobustTree(
                max_depth_edges=9, allowed_features=list(subset),
                lam=self.lam, robust=True, min_gain=self.min_gain,
                min_samples_leaf=5, max_nodes=1024)
            tree.fit(X, y)
            glob_nodes = []
            for node in tree.nodes_:
                gn = dict(node)
                if int(node["is_leaf"]):
                    n = int(node["n"])
                    na = int(node["n_attack"])
                    p = (na / float(n)) if n else 0.0
                    gn["leaf_class"] = 1 if p > 0.5 else 0
                    gn["leaf_score"] = _leaf_score(p)
                else:
                    gn["leaf_class"] = 0
                    gn["leaf_score"] = 0
                glob_nodes.append(gn)
            self.expert_trees.append(tree)
            self.tier2_by_expert[e] = glob_nodes
        self.stats_ = {
            "tier1_nodes": len(self.tier1_nodes),
            "tier1_depth_edges": int(t1.depth_edges_),
            "expert_nodes": [len(self.tier2_by_expert[e]) for e in range(3)],
            "bidir": int(self.bidir),
        }
        return self

    def export_tier1_csv(self, path):
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(["node_id", "feature_id", "is_leaf", "leaf_class",
                        "left_child", "right_child", "threshold"])
            for i, nd in enumerate(self.tier1_nodes):
                if int(nd["is_leaf"]):
                    w.writerow([i, 0, 1, int(nd["leaf_class"]), 0, 0, 0])
                else:
                    w.writerow([i, int(nd["feature_id"]), 0, 0,
                                int(nd["left_child"]), int(nd["right_child"]),
                                int(nd["threshold"])])

    def export_tier2_csv(self, path):
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(["expert_id", "node_id", "feature_id", "is_leaf",
                        "leaf_class", "leaf_score", "left_child",
                        "right_child", "threshold"])
            for e in range(3):
                for i, nd in enumerate(self.tier2_by_expert[e]):
                    if int(nd["is_leaf"]):
                        w.writerow([e, i, 0, 1, int(nd["leaf_class"]),
                                    int(nd["leaf_score"]), 0, 0, 0])
                    else:
                        w.writerow([e, i, int(nd["feature_id"]), 0, 0, 0,
                                    int(nd["left_child"]),
                                    int(nd["right_child"]),
                                    int(nd["threshold"])])

    def predict_tier1(self, feat):
        return eval_tier1_nodes(self.tier1_nodes, feat)

    def predict_tier2(self, feat, expert_id, sticky=20, threshold=0):
        return eval_tier2_all(self.tier2_by_expert, feat, expert_id,
                              sticky, threshold)

    def predict_cascade(self, feat, expert_id, sticky=20, threshold=0):
        return predict_cascade_nodes(self.tier1_nodes, self.tier2_by_expert,
                                     feat, expert_id, sticky, threshold)
