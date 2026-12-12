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


def family_sample_weights(families, y):
    """Per-row family-balanced weights (float64) summing to n.

    families is a per-row array of str labels (benign_normal,
    benign_3g, slowloris, http_flood, tls_c2, ...); benign_* rows are
    expected to have y == 0. Total weight is split evenly: benign
    rows get n/2 in total and attack rows get n/2 in total (if one
    side is absent its share goes to the other side so the sum stays
    n). Within benign, benign_3g gets share 0.375 and benign_normal
    0.625 of the benign total; if a benign family is absent its share
    redistributes to the other benign family (so with no benign_3g
    rows, benign_normal gets the whole benign half). Any other
    benign_* label is counted in the benign_normal bucket. Within
    attack, each present attack family gets an equal share of the
    attack half (absent attack families are skipped and shares are
    renormalized over the present families). Per-row weight is
    family_target_total / family_count. Multiple horizon snapshots
    of the same flow (pkt_count 5/6/8/12/20) are ordinary rows here.
    """
    fams = [str(f) for f in list(families)]
    yy = np.asarray(y, dtype=np.int64).reshape(-1)
    n = int(len(yy))
    if n == 0:
        return np.zeros((0,), dtype=np.float64)
    if len(fams) != n:
        raise ValueError("families/y length mismatch")
    weights = np.zeros((n,), dtype=np.float64)
    benign_idx = np.nonzero(yy == 0)[0]
    attack_idx = np.nonzero(yy == 1)[0]
    # Side totals: halves when both sides present, else all to present.
    if len(benign_idx) and len(attack_idx):
        benign_total = n / 2.0
        attack_total = n / 2.0
    elif len(benign_idx):
        benign_total = float(n)
        attack_total = 0.0
    else:
        benign_total = 0.0
        attack_total = float(n)
    # Benign buckets: benign_3g vs benign_normal (other benign_* -> normal).
    def _benign_bucket(fam):
        return "benign_3g" if fam == "benign_3g" else "benign_normal"
    if len(benign_idx) and benign_total > 0:
        buckets = {}
        for i in benign_idx:
            buckets.setdefault(_benign_bucket(fams[int(i)]), []).append(int(i))
        has_3g = "benign_3g" in buckets
        has_norm = "benign_normal" in buckets
        targets = {}
        if has_3g and has_norm:
            targets["benign_3g"] = 0.375 * benign_total
            targets["benign_normal"] = 0.625 * benign_total
        elif has_3g:
            targets["benign_3g"] = benign_total
        else:
            targets["benign_normal"] = benign_total
        for key, idxs in buckets.items():
            per = targets[key] / float(len(idxs))
            for i in idxs:
                weights[i] = per
    if len(attack_idx) and attack_total > 0:
        buckets = {}
        for i in attack_idx:
            buckets.setdefault(fams[int(i)], []).append(int(i))
        per_family = attack_total / float(len(buckets))
        for key, idxs in buckets.items():
            per = per_family / float(len(idxs))
            for i in idxs:
                weights[i] = per
    return weights.astype(np.float64, copy=False)


def _best_split(X, y, allowed, lam, robust, min_samples_leaf, sample_weight=None):
    n = len(y)
    if n == 0:
        return None
    # Weighted counts when sample_weight is given (benign purity and
    # Gini use weight sums); min_samples_leaf/min_samples_split keep
    # applying to RAW row counts. With sample_weight=None weights are
    # all 1.0 and results are identical to the unweighted path.
    if sample_weight is None:
        w = np.ones((n,), dtype=np.float64)
    else:
        w = np.asarray(sample_weight, dtype=np.float64).reshape(-1)
        if len(w) != n:
            raise ValueError("sample_weight length mismatch")
    total_w = float(w.sum())
    if total_w <= 0:
        return None
    total1 = float((w * y.astype(np.float64)).sum())
    total1_raw = int(y.sum())
    parent_gini = _gini(total_w, total1)
    best = None  # (score, gain, feature, tau)
    atk_all = np.sort(X[y == 1]) if total1_raw > 0 else None
    for j in sorted(allowed):
        vals = X[:, j]
        order = np.argsort(vals, kind="mergesort")
        sv = vals[order]
        sy = y[order].astype(np.int64)
        sw = w[order]
        cum1 = np.cumsum(sw * sy.astype(np.float64))
        cumw = np.cumsum(sw)
        bounds = np.nonzero(sv[:-1] < sv[1:])[0]
        if len(bounds) == 0:
            continue
        left_n = (bounds + 1).astype(np.float64)
        left_w = cumw[bounds].astype(np.float64)
        left1 = cum1[bounds].astype(np.float64)
        right_n = float(n) - left_n
        right_w = float(total_w) - left_w
        right1 = float(total1) - left1
        valid = ((left_n >= min_samples_leaf) & (right_n >= min_samples_leaf)
                 & (left_w > 0) & (right_w > 0))
        if not np.any(valid):
            continue
        taus = sv[bounds].astype(np.int64)
        if robust and total1_raw > 0:
            atk_mask = (y == 1)
            atk_vals = X[atk_mask, j].astype(np.int64)
            atk_w = w[atk_mask]
            atk_order = np.argsort(atk_vals, kind="mergesort")
            atk = atk_vals[atk_order]
            atk_pref = np.concatenate(([0.0], np.cumsum(atk_w[atk_order])))
            # Phase 5B: cap danger-band budgets at 5% of this node's
            # feature range. The hardcoded absolute EPSILON table
            # (e.g. byte_count eps_up=200000 vs live values ~2000)
            # moved ALL attack weight across every candidate tau,
            # collapsing robust gain to ~0 and leaving experts with
            # a single mixed leaf (scores 1..3, recall 0). Relative
            # capping preserves the asymmetric-margin intent at the
            # data's own scale.
            feat_range = float(sv[-1] - sv[0]) if len(sv) else 0.0
            eps_up = min(float(EPS_UP[j]), 0.05 * feat_range)
            eps_down = min(float(EPS_DOWN[j]), 0.05 * feat_range)
            # Moved ATTACK WEIGHTS in the danger band (searchsorted on
            # sorted attack feature values + prefix weight sums).
            moved_from_left = (
                atk_pref[np.searchsorted(atk, taus, side="right")]
                - atk_pref[np.searchsorted(atk, taus - eps_up, side="right")])
            moved_from_right = (
                atk_pref[np.searchsorted(atk, taus + eps_down, side="right")]
                - atk_pref[np.searchsorted(atk, taus, side="right")])
            benign_purity_left = (left_w - left1) / np.maximum(left_w, 1e-12)
            benign_purity_right = (right_w - right1) / np.maximum(right_w, 1e-12)
            benign_is_right = benign_purity_right > benign_purity_left
            left1_p = np.where(benign_is_right,
                               left1 - moved_from_left,
                               left1 + moved_from_right)
            left1_p = np.clip(left1_p, 0, left_w)
        else:
            left1_p = left1
        right1_p = float(total1) - left1_p
        # Gini per child (vectorized).
        def _gini_arr(nn, n1):
            p = np.where(nn > 0, n1 / np.maximum(nn, 1e-12), 0.0)
            return 2.0 * p * (1.0 - p)
        gl = _gini_arr(left_w, left1_p)
        gr = _gini_arr(right_w, right1_p)
        weighted = (left_w * gl + right_w * gr) / float(total_w)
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

    def fit(self, X, y, sample_weight=None):
        X = np.asarray(X, dtype=np.int64)
        y = np.asarray(y, dtype=np.int64).reshape(-1)
        if X.ndim != 2 or X.shape[1] != NUM_FEATURES:
            raise ValueError("X must have shape (n, 18)")
        if len(y) != len(X) or len(y) == 0:
            raise ValueError("X/y length mismatch or empty")
        if sample_weight is None:
            sw_all = np.ones((len(y),), dtype=np.float64)
        else:
            sw_all = np.asarray(sample_weight, dtype=np.float64).reshape(-1)
            if len(sw_all) != len(y):
                raise ValueError("sample_weight length mismatch")
            if np.any(sw_all < 0):
                raise ValueError("sample_weight must be non-negative")
        self.sample_weight_ = sw_all if sample_weight is not None else None
        counter = [0]

        def build(Xs, ys, ws, depth, pre_counted=False):
            if not pre_counted:
                counter[0] += 1
            node = {"feature_id": 0, "is_leaf": 1, "threshold": 0,
                    "left": None, "right": None,
                    "n": int(len(ys)), "n_attack": int(ys.sum()),
                    "w_n": float(ws.sum()),
                    "w_attack": float(ws[ys == 1].sum()) if len(ys) else 0.0}
            # min_samples_split applies to RAW row counts (len(ys)).
            if (depth >= self.max_depth_edges
                    or len(ys) < self.min_samples_split
                    or counter[0] + 2 > self.max_nodes
                    or len(np.unique(ys)) < 2
                    or node["w_attack"] <= 0
                    or node["w_n"] - node["w_attack"] <= 0):
                return node
            best = _best_split(Xs, ys, self.allowed_features, self.lam,
                               self.robust, self.min_samples_leaf,
                               sample_weight=ws)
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
            node["left"] = build(Xs[left_mask], ys[left_mask], ws[left_mask], depth + 1, pre_counted=True)
            node["right"] = build(Xs[~left_mask], ys[~left_mask], ws[~left_mask], depth + 1, pre_counted=True)
            return node

        nested = build(X, y, sw_all, 0)
        flat = []

        def flatten(nd):
            idx = len(flat)
            flat.append({"feature_id": int(nd["feature_id"]),
                         "is_leaf": int(nd["is_leaf"]),
                         "leaf_class": 0, "leaf_score": 0,
                         "left_child": 0, "right_child": 0,
                         "threshold": int(nd["threshold"]),
                         "n": int(nd["n"]),
                         "n_attack": int(nd["n_attack"]),
                         "w_n": float(nd.get("w_n", float(nd["n"]))),
                         "w_attack": float(nd.get("w_attack", float(nd["n_attack"])))})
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


def _tier1_leaf_index(nodes, feat):
    """Leaf index reached within TIER1_MAX_VISITS, or -1 on exhaustion."""
    if not nodes:
        return -1
    idx = 0
    for _ in range(TIER1_MAX_VISITS):
        if idx < 0 or idx >= len(nodes):
            return -1
        node = nodes[idx]
        if int(node.get("is_leaf", 0)):
            return int(idx)
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= NUM_FEATURES:
            return -1
        if int(feat[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return -1


def _tier1_leaf_id(tree_nodes, row):
    """Leaf index reached by row within TIER1_MAX_VISITS, or -1.

    Walk semantics mirror eval_tier1_nodes / _tier1_leaf_index:
    at each internal node, feat <= threshold goes left, otherwise
    right; exhaustion (max visits, bad index/feature) returns -1
    (callers treat -1 as escalate / class 2).
    """
    if not tree_nodes:
        return -1
    idx = 0
    for _ in range(TIER1_MAX_VISITS):
        if idx < 0 or idx >= len(tree_nodes):
            return -1
        node = tree_nodes[idx]
        if int(node.get("is_leaf", 0)):
            return int(idx)
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= NUM_FEATURES:
            return -1
        if int(row[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return -1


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


def precision_recall_f1_mcc(tp, fp, tn, fn):
    """Precision/recall/F1/MCC from binary confusion counts.

    Denominators: precision uses tp+fp (predicted positives),
    recall uses tp+fn (actual positives), F1 is the harmonic mean
    of precision and recall (0.0 when precision+recall == 0), and
    MCC uses sqrt((tp+fp)(tp+fn)(tn+fp)(tn+fn)). Any zero
    denominator yields 0.0 for that metric.
    """
    tp = float(tp)
    fp = float(fp)
    tn = float(tn)
    fn = float(fn)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)
    denom_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = ((tp * tn - fp * fn) / math.sqrt(denom_sq)
           if denom_sq > 0 else 0.0)
    return {"precision": float(precision), "recall": float(recall),
            "f1": float(f1), "mcc": float(mcc)}


def mcc_from_counts(tp, fp, tn, fn):
    """MCC float from tp/fp/tn/fn (0.0 on a zero denominator)."""
    return float(precision_recall_f1_mcc(tp, fp, tn, fn)["mcc"])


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



def downsample_slowloris(X, y, families, expert_ids=None, seed=42,
                         cap_ratio=2.0):
    """Cap slowloris snapshot rows to cap_ratio * max(other attack
    family row counts) (seeded, without replacement). Benign and
    other attack families are untouched. Returns
    (X2, y2, families2, expert_ids2, stats)."""
    X = np.asarray(X)
    y = np.asarray(y, dtype=np.int64).reshape(-1)
    fams = [str(f) for f in list(families)]
    if len(fams) != len(y):
        raise ValueError("families/y length mismatch")
    exps = None
    if expert_ids is not None:
        exps = np.asarray(expert_ids, dtype=np.int64).reshape(-1)
        if len(exps) != len(y):
            raise ValueError("expert_ids length mismatch")
    counts = {}
    for f in fams:
        counts[f] = counts.get(f, 0) + 1
    others = [counts[f] for f in ("http_flood", "tls_c2") if counts.get(f, 0) > 0]
    slow_idx = [i for i, f in enumerate(fams) if f == "slowloris"]
    stats = {"slowloris_before": int(len(slow_idx)), "cap": None,
             "slowloris_after": int(len(slow_idx))}
    if not slow_idx or not others:
        return X.copy(), y.copy(), list(fams), (None if exps is None else exps.copy()), stats
    cap = int(math.ceil(float(cap_ratio) * float(max(others))))
    stats["cap"] = int(cap)
    if len(slow_idx) <= cap:
        return X.copy(), y.copy(), list(fams), (None if exps is None else exps.copy()), stats
    rng = np.random.default_rng(int(seed))
    chosen = sorted(rng.choice(np.array(slow_idx, dtype=np.int64),
                                size=cap, replace=False).tolist())
    keep = sorted([i for i, f in enumerate(fams) if f != "slowloris"] + chosen)
    stats["slowloris_after"] = int(cap)
    return (X[keep], y[keep], [fams[i] for i in keep],
            (None if exps is None else exps[keep]), stats)


class OrthoGuardTrainer:
    def __init__(self, bidir=True, lam=1.5, min_gain=0.001,
                 tier1_min_samples_leaf=5, lam_t1=None, lam_t2=None):
        self.bidir = bool(bidir)
        self.lam_t2 = float(lam if lam_t2 is None else lam_t2)
        self.lam = self.lam_t2
        self.lam_t1 = float(0.0 if lam_t1 is None else lam_t1)
        self.min_gain = float(min_gain)
        self.tier1_min_samples_leaf = int(tier1_min_samples_leaf)
        self.tier1_tree = None
        self.expert_trees = []
        self.tier1_nodes = []
        self.tier2_by_expert = {0: [], 1: [], 2: []}
        self.stats_ = {}
        self.sample_weight_ = None
        self.min_pkts_to_eval_ = 4
        self.tier2_threshold_ = 0
        self.calibration_ = None

    def _expert_subsets(self):
        e2 = [9, 10, 11, 14, 15, 16, 17] if self.bidir else [9, 10, 11, 14, 12, 13]
        return [[0, 1, 2, 3, 4, 12], [5, 6, 7, 8, 13, 0], e2]

    def fit(self, X, y, expert_ids=None, families=None, sample_weight=None):
        X = np.asarray(X, dtype=np.int64).copy()
        y = np.asarray(y, dtype=np.int64).reshape(-1)
        if X.ndim != 2 or X.shape[1] != NUM_FEATURES:
            raise ValueError("X must have shape (n, 18)")
        if len(y) != len(X):
            raise ValueError("X/y length mismatch")
        weights = None
        if sample_weight is not None:
            weights = np.asarray(sample_weight, dtype=np.float64).reshape(-1)
            if len(weights) != len(X):
                raise ValueError("sample_weight length mismatch")
            if np.any(weights < 0):
                raise ValueError("sample_weight must be non-negative")
        elif families is not None:
            weights = family_sample_weights(families, y)
        self.sample_weight_ = weights
        weighted = weights is not None
        # A fresh fit invalidates any prior calibration defaults.
        self.min_pkts_to_eval_ = 4
        self.tier2_threshold_ = 0
        self.calibration_ = None
        if not self.bidir:
            X[:, 15] = 0
            X[:, 16] = 0
            X[:, 17] = 0
        # Tier 1 (max 3 edges = 4 visits, eval bound in BPF).
        # Phase 4.5B tier1 restricted to ingress features 0..14
        # (15..17 bidirectional srv features excluded -- they are
        # ~0 at live pkt_count=5 first evaluation and collapse
        # under asymmetric routing; they remain available to
        # Tier-2 expert 2 when bidir=1 via _expert_subsets).
        # Backward-compat: exported tier1 CSV node feature ids
        # remain global ids 0..14, loader/BPF unchanged.
        # Clean fast-path (Phase 5B Fix-1): tier1 is only a fast-path
        # filter, so it is trained with clean weighted Gini
        # (robust=False => epsilon=0, no danger-band attack movement)
        # and lam_t1 (default 0.0 when lam_t1=None). Robustness to
        # bounded perturbations belongs to tier2, whose experts are
        # unchanged (robust=True, lam_t2 default 1.5).
        t1 = CostAwareRobustTree(
            max_depth_edges=3, allowed_features=list(range(15)),
            lam=self.lam_t1, robust=False, min_gain=self.min_gain,
            min_samples_leaf=self.tier1_min_samples_leaf, max_nodes=32)
        t1.fit(X, y, sample_weight=weights)
        # Initial labels only, from pooled TRAINING purity.
        # calibrate() relabels tier1 leaves by first-eval VALIDATION
        # purity; an exported model before calibrate is therefore
        # not used live.
        for node in t1.nodes_:
            if int(node["is_leaf"]):
                n = int(node["n"])
                na = int(node["n_attack"])
                if weighted:
                    wn = float(node.get("w_n", float(n)))
                    wa = float(node.get("w_attack", float(na)))
                    p_atk = (wa / wn) if wn > 0 else 0.0
                else:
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
                lam=self.lam_t2, robust=True, min_gain=self.min_gain,
                min_samples_leaf=5, max_nodes=1024)
            tree.fit(X, y, sample_weight=weights)
            glob_nodes = []
            for node in tree.nodes_:
                gn = dict(node)
                if int(node["is_leaf"]):
                    n = int(node["n"])
                    na = int(node["n_attack"])
                    if weighted:
                        wn = float(node.get("w_n", float(n)))
                        wa = float(node.get("w_attack", float(na)))
                        p = (wa / wn) if wn > 0 else 0.0
                    else:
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
            "weighted": bool(weighted),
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

    def _cascade_predict_calibrated(self, feat, expert_id, min_pkts, threshold):
        """Cascade final label for calibration: rows with pkt_count
        below min_pkts are never evaluated live and predict benign
        (0); evaluated rows go tier1 leaf0->0, leaf1->1, leaf2->tier2
        consensus with the given vote threshold (sticky=20)."""
        if int(feat[0]) < int(min_pkts):
            return 0
        t1 = eval_tier1_nodes(self.tier1_nodes, feat)
        if t1 == 0:
            return 0
        if t1 == 1:
            return 1
        soft = eval_tier2_all(self.tier2_by_expert, feat, expert_id, 20, threshold)
        return int(soft["is_attack"])

    def calibrate(self, X_val, y_val, families_val, expert_ids_val,
                  flow_keys=None, alpha_fpr=0.025):
        """Flow-grouped FPR-constrained calibration (Phase 5B Fix-1).

        Validation rows are horizon snapshots; rows sharing a flow
        key (flow_keys; row-as-flow fallback when None) are grouped
        and only each flow's FIRST evaluated snapshot (smallest
        pkt_count >= min_pkts candidate) counts -- matching live
        latched FPR/recall semantics. Tier1 labels come from
        FIRST-EVAL VALIDATION purity (family_sample_weights over
        validation rows, routed first-eval rows only): leaf 0 iff
        weighted benign fraction >= p_ben and raw routed count
        >= TIER1_N_MIN, leaf 1 iff weighted attack fraction >=
        p_atk and raw >= TIER1_N_MIN, else 2. Tier1 sweep: p_ben in
        {0.80,0.85,0.88,0.90,0.92,0.95,0.97} x p_atk in
        {0.95,0.97,0.99} x min_pkts in {4,5,6}. Tier1 feasible
        (strict tier) iff pooled benign fastdrop FPR <= 0.01 AND
        every benign subgroup (distinct y==0 family among evaluated
        rows, eval >= 1) fastdrop FPR <= 0.01 AND attack escape
        (leaf0 on evaluated attacks) <= 0.05; a relaxed tier allows
        escape <= 0.08 (chosen only when the strict tier is empty,
        recorded via tier1_escape_relaxed, feasible_tier1 stays
        False). Among feasible candidates maximize evaluated pooled
        benign offload (fastpass fraction), tie-break LOWER
        p_ben+p_atk then smaller min_pkts. Tier2 sweep: thresholds
        10..300 step 5, feasible iff pooled benign cascade FPR
        <= alpha_fpr (default 0.025) AND every benign subgroup FPR
        <= alpha AND evaluated attack recall >= 0.70; among
        feasible maximize recall, tie-break lowest threshold.
        Fallbacks are documented in calibration_ candidates.
        """
        if self.tier1_tree is None or not self.tier1_nodes:
            raise ValueError("calibrate requires a fitted trainer")
        Xv = np.asarray(X_val, dtype=np.int64)
        yv = np.asarray(y_val, dtype=np.int64).reshape(-1)
        if Xv.ndim != 2 or Xv.shape[1] != NUM_FEATURES:
            raise ValueError("X_val must have shape (n, 18)")
        n_val = int(len(yv))
        if len(Xv) != n_val or len(Xv) == 0:
            raise ValueError("X_val/y_val length mismatch or empty")
        fams = [str(f) for f in list(families_val)]
        if len(fams) != n_val:
            raise ValueError("families_val length mismatch")
        if expert_ids_val is None:
            exps = np.zeros((n_val,), dtype=np.int64)
        else:
            exps = np.asarray(expert_ids_val, dtype=np.int64).reshape(-1)
            if len(exps) != n_val:
                raise ValueError("expert_ids_val length mismatch")
        if flow_keys is None:
            flow_list = [str(i) for i in range(n_val)]
        else:
            flow_list = [str(k) for k in list(flow_keys)]
            if len(flow_list) != n_val:
                raise ValueError("flow_keys length mismatch")
        alpha_fpr = float(alpha_fpr)
        nodes = self.tier1_nodes
        groups = {}
        for i, k in enumerate(flow_list):
            groups.setdefault(k, []).append(i)
        group_list = list(groups.values())

        def _first_eval(idxs, min_pkts):
            best = None
            for i in idxs:
                if int(Xv[i, 0]) >= int(min_pkts) and (
                        best is None or int(Xv[i, 0]) < int(Xv[best, 0])):
                    best = i
            return best

        # Validation family weights for first-eval leaf purity.
        # NOTE: weights are computed over ALL validation rows via
        # family_sample_weights(families_val, y_val); the routed
        # first-eval subset inherits each row's weight, so family
        # totals in a leaf reflect the first-eval subset, not a
        # re-normalization over that subset.
        val_weights = family_sample_weights(fams, yv)

        def _first_eval_rows(min_pkts):
            rows = []
            for idxs in group_list:
                i = _first_eval(idxs, min_pkts)
                if i is not None:
                    rows.append(i)
            return rows

        def _label_from_stats(stats, leaf_id, p_ben, p_atk):
            # Raw-count gate kept at TIER1_N_MIN (>= 20 routed
            # first-eval rows): a weighted-total/raw>=5 variant was
            # considered but rejected to avoid weakening the gate
            # on small validation leaves.
            if leaf_id < 0 or leaf_id >= len(nodes):
                return 2
            if not int(nodes[leaf_id].get("is_leaf", 0)):
                return 2
            wb, wa, raw = stats.get(leaf_id, (0.0, 0.0, 0))
            tot = wb + wa
            if tot <= 0 or int(raw) < TIER1_N_MIN:
                return 2
            if (wb / tot) >= float(p_ben):
                return 0
            if (wa / tot) >= float(p_atk):
                return 1
            return 2

        tier1_candidates = []
        leaf_stats_by_min = {}
        for min_pkts in (4, 5, 6):
            first_pairs = [(i, _tier1_leaf_id(nodes, Xv[i]))
                           for i in _first_eval_rows(min_pkts)]
            stats = {}
            for i, lid in first_pairs:
                if lid < 0 or lid >= len(nodes):
                    continue
                if not int(nodes[lid].get("is_leaf", 0)):
                    continue
                ent = stats.setdefault(lid, [0.0, 0.0, 0])
                if int(yv[i]) == 0:
                    ent[0] += float(val_weights[i])
                else:
                    ent[1] += float(val_weights[i])
                ent[2] += 1
            leaf_stats_by_min[int(min_pkts)] = stats
            for p_ben in (0.80, 0.85, 0.88, 0.90, 0.92, 0.95, 0.97):
                for p_atk in (0.95, 0.97, 0.99):
                    subgroups = {}
                    pooled_ev = 0
                    pooled_fp = 0
                    pooled_fd = 0
                    atk_ev = 0
                    atk_escape = 0
                    for i, lid in first_pairs:
                        c = _label_from_stats(stats, lid, p_ben, p_atk)
                        if int(yv[i]) == 0:
                            ent = subgroups.setdefault(fams[i], [0, 0, 0])
                            ent[0] += 1
                            pooled_ev += 1
                            if c == 0:
                                ent[1] += 1
                                pooled_fp += 1
                            elif c == 1:
                                ent[2] += 1
                                pooled_fd += 1
                        else:
                            atk_ev += 1
                            if c == 0:
                                atk_escape += 1
                    pooled_fpr = (pooled_fd / float(pooled_ev)) if pooled_ev else 0.0
                    offload = (pooled_fp / float(pooled_ev)) if pooled_ev else 0.0
                    escape = (atk_escape / float(atk_ev)) if atk_ev else 0.0
                    benign_subgroups = {}
                    max_subgroup_fpr = 0.0
                    fpr_3g_t1 = pooled_fpr
                    for fam_name, (ev_f, fp_f, fd_f) in subgroups.items():
                        if ev_f < 1:
                            continue
                        rate_f = fd_f / float(ev_f)
                        if rate_f > max_subgroup_fpr:
                            max_subgroup_fpr = float(rate_f)
                        if fam_name == "benign_3g":
                            fpr_3g_t1 = float(rate_f)
                        benign_subgroups[fam_name] = {
                            "evaluated": int(ev_f),
                            "fastdrop": int(fd_f),
                            "fastdrop_fpr": float(rate_f),
                        }
                    fpr_ok_t1 = bool(pooled_fpr <= 0.01
                                     and max_subgroup_fpr <= 0.01)
                    feasible_005 = bool(fpr_ok_t1 and escape <= 0.05)
                    feasible_008 = bool(fpr_ok_t1 and escape <= 0.08)
                    tier1_candidates.append({
                        "p_ben": float(p_ben), "p_atk": float(p_atk),
                        "min_pkts": int(min_pkts),
                        "evaluated_clean": int(pooled_ev),
                        "evaluated_pooled": int(pooled_ev),
                        "fastpass": int(pooled_fp),
                        "fastdrop": int(pooled_fd),
                        "offload_eval": float(offload),
                        "fastdrop_fpr_pooled": float(pooled_fpr),
                        "fastdrop_fpr_normal": float(pooled_fpr),
                        "fastdrop_fpr_3g": float(fpr_3g_t1),
                        "max_subgroup_fastdrop_fpr": float(max_subgroup_fpr),
                        "escape_attack": float(escape),
                        "evaluated_attack": int(atk_ev),
                        "benign_subgroups": dict(benign_subgroups),
                        "feasible": bool(feasible_005),
                        "feasible_005": bool(feasible_005),
                        "feasible_008": bool(feasible_008),
                        "tier1_escape_relaxed": bool(feasible_008
                                                     and not feasible_005),
                    })
        feasible_t1 = [c for c in tier1_candidates if c["feasible"]]
        relaxed_t1 = [c for c in tier1_candidates
                      if c.get("feasible_008") and not c["feasible"]]
        tier1_escape_relaxed = False
        if feasible_t1:
            chosen_t1 = sorted(
                feasible_t1,
                key=lambda c: (-c["offload_eval"],
                               (c["p_ben"] + c["p_atk"]),
                               c["min_pkts"]))[0]
            feasible_tier1 = True
        elif relaxed_t1:
            chosen_t1 = sorted(
                relaxed_t1,
                key=lambda c: (-c["offload_eval"],
                               (c["p_ben"] + c["p_atk"]),
                               c["min_pkts"]))[0]
            feasible_tier1 = False
            tier1_escape_relaxed = True
        else:
            chosen_t1 = sorted(
                tier1_candidates,
                key=lambda c: (c["fastdrop_fpr_pooled"],
                               c["escape_attack"], -c["offload_eval"],
                               (c["p_ben"] + c["p_atk"]),
                               c["min_pkts"]))[0]
            feasible_tier1 = False
        chosen_p_ben = float(chosen_t1["p_ben"])
        chosen_p_atk = float(chosen_t1["p_atk"])
        chosen_min_pkts = int(chosen_t1["min_pkts"])
        chosen_stats = leaf_stats_by_min.get(chosen_min_pkts, {})
        for idx, nd in enumerate(nodes):
            if int(nd.get("is_leaf", 0)):
                nd["leaf_class"] = _label_from_stats(
                    chosen_stats, idx, chosen_p_ben, chosen_p_atk)
            else:
                nd["leaf_class"] = 0
        self.min_pkts_to_eval_ = chosen_min_pkts

        flow_evals = []
        for idxs in group_list:
            i = _first_eval(idxs, chosen_min_pkts)
            if i is None:
                continue
            c = eval_tier1_nodes(nodes, Xv[i])
            score = None
            if c == 2:
                soft = eval_tier2_all(self.tier2_by_expert, Xv[i],
                                      int(exps[i]), 20, 0)
                score = int(soft["weighted_score"])
            flow_evals.append((i, int(yv[i]), fams[i], int(c), score))

        def _final(c, score, thr):
            if c == 1:
                return 1
            if c == 2 and score is not None and score >= int(thr):
                return 1
            return 0

        tier2_benign_eval_total = 0
        for (_i, yv_i, _fam, _c, _s) in flow_evals:
            if yv_i == 0:
                tier2_benign_eval_total += 1

        tier2_candidates = []
        for thr in range(10, 301, 5):
            per_benign = {}
            per_attack = {}
            pooled_ev = 0
            pooled_fp = 0
            atk_ev = 0
            atk_tp = 0
            for (_i, yv_i, fam, c, score) in flow_evals:
                pred = _final(c, score, thr)
                if yv_i == 0:
                    ent = per_benign.setdefault(fam, [0, 0])
                    ent[0] += 1
                    ent[1] += pred
                    pooled_ev += 1
                    pooled_fp += pred
                else:
                    atk_ev += 1
                    atk_tp += pred
                    ent = per_attack.setdefault(fam, [0, 0])
                    ent[0] += 1
                    ent[1] += pred
            pooled_fpr_t2 = (pooled_fp / float(pooled_ev)) if pooled_ev else 0.0
            # Tier2 subgroup dicts carry fp/fpr plus fastdrop/
            # fastdrop_fpr aliases (= fp count / rate) for shape
            # compatibility with the tier1 subgroup dicts.
            benign_subgroups_t2 = {}
            max_subgroup_fpr_t2 = 0.0
            ev_n_t2 = 0
            ev_3_t2 = 0
            fp_3_t2 = 0
            for fam_name, (ev_f, fp_f) in per_benign.items():
                if ev_f < 1:
                    continue
                rate_f = fp_f / float(ev_f)
                if rate_f > max_subgroup_fpr_t2:
                    max_subgroup_fpr_t2 = float(rate_f)
                if fam_name == "benign_normal":
                    ev_n_t2 = int(ev_f)
                elif fam_name == "benign_3g":
                    ev_3_t2 = int(ev_f)
                    fp_3_t2 = int(fp_f)
                benign_subgroups_t2[fam_name] = {
                    "evaluated": int(ev_f),
                    "fp": int(fp_f),
                    "fpr": float(rate_f),
                    "fastdrop": int(fp_f),
                    "fastdrop_fpr": float(rate_f),
                }
            fpr_3_t2 = (fp_3_t2 / float(ev_3_t2)) if ev_3_t2 else float(pooled_fpr_t2)
            recall = (atk_tp / float(atk_ev)) if atk_ev else 0.0
            per_family_recall = {}
            for fam_name, (ev_f, tp_f) in per_attack.items():
                per_family_recall[fam_name] = (tp_f / float(ev_f)) if ev_f else 0.0
            fpr_ok_t2 = bool(pooled_ev > 0
                             and pooled_fpr_t2 <= alpha_fpr
                             and max_subgroup_fpr_t2 <= alpha_fpr)
            feasible_t2_cand = bool(fpr_ok_t2 and recall >= 0.70)
            tier2_candidates.append({
                "threshold": int(thr),
                "fpr_pooled": float(pooled_fpr_t2),
                "fpr_normal": float(pooled_fpr_t2),
                "fpr_3g": float(fpr_3_t2),
                "max_subgroup_fpr": float(max_subgroup_fpr_t2),
                "evaluated_normal": int(ev_n_t2),
                "evaluated_3g": int(ev_3_t2),
                "evaluated_pooled": int(pooled_ev),
                "attack_recall": float(recall),
                "evaluated_attack": int(atk_ev),
                "per_family_recall": dict(per_family_recall),
                "benign_subgroups": dict(benign_subgroups_t2),
                "feasible_fpr_only": bool(fpr_ok_t2),
                "feasible": bool(feasible_t2_cand),
            })
        feasible_t2 = [c for c in tier2_candidates if c["feasible"]]
        if feasible_t2:
            chosen_t2 = sorted(feasible_t2,
                               key=lambda c: (-c["attack_recall"],
                                              c["threshold"]))[0]
            feasible_tier2 = True
        elif tier2_benign_eval_total == 0:
            # No evaluated benign rows: FPR constraints cannot be
            # established, so never feasible; choose by recall only.
            chosen_t2 = sorted(tier2_candidates,
                               key=lambda c: (-c["attack_recall"],
                                              c["threshold"]))[0]
            feasible_tier2 = False
        else:
            fpr_only_t2 = [c for c in tier2_candidates
                           if c.get("feasible_fpr_only")]
            if fpr_only_t2:
                chosen_t2 = sorted(fpr_only_t2,
                                   key=lambda c: (-c["attack_recall"],
                                                  c["threshold"]))[0]
            else:
                chosen_t2 = sorted(
                    tier2_candidates,
                    key=lambda c: (c["fpr_pooled"],
                                   -c["attack_recall"],
                                   c["threshold"]))[0]
            feasible_tier2 = False
        chosen_thr = int(chosen_t2["threshold"])
        self.tier2_threshold_ = chosen_thr

        def _clean_summary(fam):
            ev = 0
            fp = 0
            fd = 0
            esc = 0
            for (_i, yv_i, f, c, _s) in flow_evals:
                if yv_i != 0 or f != fam:
                    continue
                ev += 1
                if c == 0:
                    fp += 1
                elif c == 1:
                    fd += 1
                else:
                    esc += 1
            return {"evaluated": int(ev), "fastpass": int(fp),
                    "fastdrop": int(fd), "escalate": int(esc),
                    "fpr_fastdrop": (fd / float(ev)) if ev else 0.0}

        def _clean_summary_pooled():
            ev = 0
            fp = 0
            fd = 0
            esc = 0
            for (_i, yv_i, f, c, _s) in flow_evals:
                if yv_i != 0:
                    continue
                ev += 1
                if c == 0:
                    fp += 1
                elif c == 1:
                    fd += 1
                else:
                    esc += 1
            return {"evaluated": int(ev), "fastpass": int(fp),
                    "fastdrop": int(fd), "escalate": int(esc),
                    "fpr_fastdrop": (fd / float(ev)) if ev else 0.0}

        chosen_benign_subgroups_t1 = dict(chosen_t1.get("benign_subgroups", {}))
        chosen_benign_subgroups_t2 = dict(chosen_t2.get("benign_subgroups", {}))
        base = {
            "min_pkts_to_eval": chosen_min_pkts,
            "tier1_p_ben": chosen_p_ben,
            "tier1_p_atk": chosen_p_atk,
            "tier2_vote_threshold": chosen_thr,
            "sticky_weight_x10": 20,
            "feasible_tier1": bool(feasible_tier1),
            "feasible_tier2": bool(feasible_tier2),
            "tier1_offload_eval": float(chosen_t1["offload_eval"]),
            "tier1_escape_rate": float(chosen_t1["escape_attack"]),
            "tier1_escape_relaxed": bool(tier1_escape_relaxed),
            "tier2_attack_recall": float(chosen_t2["attack_recall"]),
            "benign_subgroups": dict(chosen_benign_subgroups_t1),
            "tier2_benign_subgroups": dict(chosen_benign_subgroups_t2),
            "val": {
                "clean_normal": _clean_summary("benign_normal"),
                "clean_3g": _clean_summary("benign_3g"),
                "clean_pooled": _clean_summary_pooled(),
                "attack_recall": float(chosen_t2["attack_recall"]),
                "tier2_attack_recall": float(chosen_t2["attack_recall"]),
                "per_family_recall": dict(chosen_t2["per_family_recall"]),
                "tier1_offload_eval": float(chosen_t1["offload_eval"]),
                "tier1_escape_attack": float(chosen_t1["escape_attack"]),
                "tier1_escape_rate": float(chosen_t1["escape_attack"]),
                "tier1_escape_relaxed": bool(tier1_escape_relaxed),
                "tier1_fastdrop_fpr_normal": float(
                    chosen_t1["fastdrop_fpr_normal"]),
                "tier1_fastdrop_fpr_3g": float(
                    chosen_t1["fastdrop_fpr_3g"]),
                "tier1_fastdrop_fpr_pooled": float(
                    chosen_t1["fastdrop_fpr_pooled"]),
                "benign_subgroups": dict(chosen_benign_subgroups_t1),
                "tier2_benign_subgroups": dict(chosen_benign_subgroups_t2),
                "evaluated_flows": int(len(flow_evals)),
                "unevaluated_flows": int(len(group_list) - len(flow_evals)),
            },
        }
        self.calibration_ = dict(base)
        self.calibration_["tier1_candidates"] = tier1_candidates
        self.calibration_["tier2_candidates"] = tier2_candidates
        return base

    def predict_cascade(self, feat, expert_id, sticky=None, threshold=None):
        # Stored calibration defaults: min_pkts_to_eval_ (4 before
        # calibration, 4/5/6 after) and tier2_threshold_ (0 before
        # calibration). Explicit sticky/threshold args override.
        # Sub-threshold rows return (2, 0, None, 0): not-evaluated pass
        # (class slot 2 is a documented sentinel here, final label 0).
        if sticky is None:
            sticky = 20
        if threshold is None:
            threshold = int(getattr(self, "tier2_threshold_", 0))
        if int(feat[0]) < int(getattr(self, "min_pkts_to_eval_", 4)):
            return (2, 0, None, 0)
        return predict_cascade_nodes(self.tier1_nodes, self.tier2_by_expert,
                                     feat, expert_id, sticky, threshold)
