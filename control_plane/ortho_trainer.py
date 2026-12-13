#!/usr/bin/env python3
"""Cost-aware & quantization-aware orthogonal tree trainer (Phase 3).

Integer-only training aligned with data_plane/og_common.h: 18 features,
Tier-1 max 4 node visits (default UNCERTAIN), Tier-2 max 10 visits per
expert (exhaustion score 0 / class 0), normalized sticky-weighted
consensus (og_norm_consensus: trunc-toward-zero (weighted*10)/total,
kernel weights 30/10 for OG-MTD and 10/10 for NoMTD). v2 feature
schema ids 0..17 (see FEATURE_NAMES); the three tier2 expert views
are strictly disjoint (VIEW0_PAYLOAD / VIEW1_TEMPORAL / VIEW2_*).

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
    "win_bytes", "ewma_pkt_len", "win_min_pkt_len", "win_max_pkt_len",
    "win_pkt_len_span", "win_small_pkt_cnt", "win_pkts",
    "win_duration_us", "ewma_iat_us", "win_min_iat_us",
    "win_max_iat_us", "win_iat_span_us", "handshake_rtt_us",
    "win_psh_cnt", "win_ack_cnt", "win_srv_pkts", "win_srv_bytes",
    "win_asym_ratio_x100",
]

# v2 feature indices (og_common.h og_feature_id18 order).
IDX_WIN_PKTS = 6  # min_pkts gate (all-rows calibration selection)

# Strictly disjoint tier2 expert views (v2).
VIEW0_PAYLOAD = [0, 1, 2, 3, 4, 5]
VIEW1_TEMPORAL = [6, 7, 8, 9, 10, 11]
VIEW2_BIDIR = [12, 13, 14, 15, 16, 17]
VIEW2_UNIDIR = [12, 13, 14]

# Tier1 restricted feature set: manipulable ingress 0..11 plus the
# win_psh/win_ack counters 13/14. Excludes handshake_rtt_us (12) and
# the server-coupled srv features (15..17).
TIER1_ALLOWED_FEATURES = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14]
FEATURE_INDEX = {name: i for i, name in enumerate(FEATURE_NAMES)}
NUM_FEATURES = 18

# Manipulation costs in (0,1]: low = trivially padded/delayed by an
# attacker, high = server-coupled bidirectional invariants.
FEATURE_COST = {
    # Manipulable ingress features 0..11: low cost (0.25..0.65).
    "win_bytes": 0.65, "ewma_pkt_len": 0.30, "win_min_pkt_len": 0.25,
    "win_max_pkt_len": 0.35, "win_pkt_len_span": 0.60,
    "win_small_pkt_cnt": 0.65, "win_pkts": 0.60,
    "win_duration_us": 0.60, "ewma_iat_us": 0.55,
    "win_min_iat_us": 0.30, "win_max_iat_us": 0.35,
    "win_iat_span_us": 0.60,
    # Implausible to forge faster than the real RTT (delay only).
    "handshake_rtt_us": 0.80,
    "win_psh_cnt": 0.65, "win_ack_cnt": 0.60,
    # Server-coupled bidirectional invariants.
    "win_srv_pkts": 0.95, "win_srv_bytes": 1.00,
    "win_asym_ratio_x100": 0.95,
}
# .get guards: a missing table entry degrades to a neutral cost
# instead of a KeyError at import time.
COST_BY_INDEX = [FEATURE_COST.get(name, 0.5) for name in FEATURE_NAMES]

# Asymmetric one-sided perturbation budgets (eps_up, eps_down) int64
# units of each feature. Upward (padding/delaying/dummy packets) is
# cheap for most ingress features; downward is limited by minimum
# functional payloads; server replies (srv_*) cannot be forged.
EPSILON = {
    # Padding raises length features (0 win_bytes, 1 ewma_pkt_len,
    # 2 win_min_pkt_len, 3 win_max_pkt_len, 4 span upwards); dummy
    # packets raise win_pkts / win_small_pkt_cnt.
    "win_bytes": (200000, 0), "ewma_pkt_len": (600, 40),
    "win_min_pkt_len": (300, 0), "win_max_pkt_len": (600, 40),
    "win_pkt_len_span": (600, 40), "win_small_pkt_cnt": (50, 0),
    "win_pkts": (50, 0),
    # Jitter/delay raises timing features (7 duration, 8 ewma_iat,
    # 9 min_iat, 10 max_iat, 11 span upwards).
    "win_duration_us": (2000000, 5000), "ewma_iat_us": (100000, 1000),
    "win_min_iat_us": (100000, 1000), "win_max_iat_us": (200000, 5000),
    "win_iat_span_us": (200000, 1000),
    # Delaying a handshake is easy; forging a faster RTT is not.
    "handshake_rtt_us": (200000, 0),
    "win_psh_cnt": (50, 0), "win_ack_cnt": (50, 0),
    # Server replies cannot be forged by the ingress attacker.
    "win_srv_pkts": (0, 0), "win_srv_bytes": (0, 0),
    "win_asym_ratio_x100": (0, 0),
}
EPS_UP = [EPSILON.get(name, (0, 0))[0] for name in FEATURE_NAMES]
EPS_DOWN = [EPSILON.get(name, (0, 0))[1] for name in FEATURE_NAMES]

TIER1_MAX_VISITS = 4
TIER2_MAX_VISITS = 10
TIER1_P_BENIGN = 0.97
TIER1_P_ATTACK = 0.97
TIER1_N_MIN = 20

# One-sided robust tier1 calibration constraints (calibrate()).
TIER1_FASTDROP_FPR_MAX = 0.01
OVERALL_PERTURBED_ESCAPE_MAX = 0.05
PERTURB_LEN_DELTAS = (64, 128, 256)
PERTURB_JITTER_DELTAS_US = (50000, 200000)
SINGLE_TREE_MAX_VISITS = 12  # c_tree_eval og_eval_tree_array bound


def _gini(n, n1):
    """Binary Gini impurity 1 - p0^2 - p1^2 in [0, 0.5].

    n1 is clamped into [0, n] first, so extreme perturbed/shifted
    counts (or label noise / scaled weights) can never produce a
    probability outside [0, 1] or a Gini outside [0, 0.5].
    """
    n = float(n)
    if n <= 0:
        return 0.0
    n1c = min(max(float(n1), 0.0), n)
    p1 = n1c / n
    p0 = 1.0 - p1
    g = 1.0 - p0 * p0 - p1 * p1
    return min(0.5, max(0.0, g))


def _gini_from_counts(n01, *args):
    """Gini from class counts: _gini_from_counts((n0, n1)).

    Also accepts the two-scalar form _gini_from_counts(n0, n1).
    Negative counts are clamped to 0 (perturbed/shifted counts are
    attacker-influenced and must stay in range); an all-zero pair
    yields 0.0. Mathematically identical to _gini(n0+n1, n1).
    """
    if args:
        n0 = float(n01)
        n1 = float(args[0])
    else:
        n0, n1 = float(n01[0]), float(n01[1])
    n0 = max(n0, 0.0)
    n1 = max(n1, 0.0)
    n = n0 + n1
    if n <= 0:
        return 0.0
    p1 = n1 / n
    p0 = 1.0 - p1
    g = 1.0 - p0 * p0 - p1 * p1
    return min(0.5, max(0.0, g))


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


def _best_split(X, y, allowed, lam, robust, min_samples_leaf, sample_weight=None,
              eps_scale=1.0):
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
    # Clamp the parent attack count into [0, total_w]: perturbed /
    # shifted or rescaled weights must never yield p1 outside [0,1].
    total1 = min(max(float(total1), 0.0), float(total_w))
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
            # eps_scale (tier1 eps_t1) scales the EPSILON budgets
            # before the 5%-of-range cap, so eps_scale=0 disables
            # the danger band and large scales saturate at the cap.
            _eps_scale = max(0.0, float(eps_scale))
            eps_up = min(float(EPS_UP[j]) * _eps_scale, 0.05 * feat_range)
            eps_down = min(float(EPS_DOWN[j]) * _eps_scale,
                           0.05 * feat_range)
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
            left1_p = np.clip(left1, 0, left_w)
        # Clamp BOTH child attack counts into [0, n_child], parent
        # count already clamped above: every gini input is in range
        # even under extreme perturbation fractions / label noise.
        right1_p = np.clip(float(total1) - left1_p, 0, right_w)
        # Gini per child (vectorized), counts clamped to [0, n].
        def _gini_arr(nn, n1):
            nn_f = np.asarray(nn, dtype=np.float64)
            n1_c = np.clip(np.asarray(n1, dtype=np.float64), 0, nn_f)
            p1 = np.where(nn_f > 0, n1_c / np.maximum(nn_f, 1e-12), 0.0)
            p0 = 1.0 - p1
            return np.clip(1.0 - p0 * p0 - p1 * p1, 0.0, 0.5)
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
                 min_samples_split=10, max_nodes=1024, eps_scale=1.0):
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
        # Scales the EPSILON danger-band budgets in _best_split
        # (values < 0 are clamped to 0 = clean split scoring).
        self.eps_scale = max(0.0, float(eps_scale))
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
                               sample_weight=ws, eps_scale=self.eps_scale)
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


def eval_tier2_expert_nodes(nodes, feat, visits=TIER2_MAX_VISITS):
    """Mirror og_tier2_eval_array for one expert: max 10 visits."""
    if not nodes:
        return (0, 0)
    idx = 0
    for _ in range(int(visits)):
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


def og_norm_consensus(scores, sticky_id, sticky_weight=30, other_weight=10):
    """v2 normalized tier2 consensus (kernel og_norm_consensus_v2).

    weighted = sticky_weight * scores[sticky_id]
             + other_weight * (the other two expert scores)
    norm_score = trunc_toward_zero(weighted * 10 / total) with
    total = sticky_weight + 2*other_weight, computed by magnitude
    division exactly as the kernel (weighted*10) // total with
    sign handling. Kernel defaults: OG-MTD weights 30/10
    (total 50), NoMTD 10/10 (total 30). Fallbacks: if both weights
    are 0 they default to 10/10; if total <= 0 the result is 0.
    A sticky_id outside 0..2 leaves every expert at other_weight
    (total is still sticky_weight + 2*other_weight), matching the
    kernel else-branch. Result is in [-1000, 1000] for expert
    scores in [-100, 100] with non-negative weights.
    """
    sc = [int(x) for x in list(scores)]
    if len(sc) != 3:
        raise ValueError("og_norm_consensus expects exactly 3 expert scores")
    sw = int(sticky_weight)
    ow = int(other_weight)
    if sw == 0 and ow == 0:
        sw = 10
        ow = 10
    total = sw + 2 * ow
    if total <= 0:
        return 0
    sid = int(sticky_id)
    if sid in (0, 1, 2):
        weighted = ow * (sc[0] + sc[1] + sc[2]) + (sw - ow) * sc[sid]
    else:
        weighted = ow * (sc[0] + sc[1] + sc[2])
    scaled = weighted * 10
    if scaled >= 0:
        return scaled // total
    return -((-scaled) // total)


def eval_tier2_all(nodes_by_expert, feat, expert_id, sticky_weight=30,
                   other_weight=10, threshold=0, visits=10):
    """Evaluate all 3 tier2 experts and combine with og_norm_consensus.

    BREAKING (v2): the old (sticky=20, threshold) x10-weighted
    signature is replaced by (sticky_weight=30, other_weight=10,
    threshold=0) in the normalized scale; weighted_score is kept
    as an alias of the new norm_score key. is_attack is 1 exactly
    when norm_score >= threshold.
    """
    scores = []
    clss = []
    for e in range(3):
        nodes = nodes_by_expert.get(e) if nodes_by_expert else None
        if nodes:
            s, c = eval_tier2_expert_nodes(nodes, feat, visits=visits)
        else:
            s, c = (0, 0)
        scores.append(int(s))
        clss.append(int(c))
    norm_score = og_norm_consensus(scores, expert_id, sticky_weight,
                                   other_weight)
    disagree = 1 if not (clss[0] == clss[1] == clss[2]) else 0
    return {"weighted_score": int(norm_score),
            "norm_score": int(norm_score),
            "is_attack": 1 if norm_score >= int(threshold) else 0,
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
                          sticky_weight=30, other_weight=10, threshold=0):
    t1 = eval_tier1_nodes(tier1_nodes, feat)
    if t1 == 0:
        return (t1, 0, None, 0)
    if t1 == 1:
        return (t1, 1, None, 0)
    soft = eval_tier2_all(tier2_by_expert, feat, expert_id,
                          sticky_weight, other_weight, threshold)
    return (t1, int(soft["is_attack"]), int(soft["norm_score"]),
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


def _pkt_count_of(feat):
    """win_pkts value of a v2 feature row (index 6; row[0] fallback
    only for short legacy rows with no index 6).
    """
    try:
        n = len(feat)
    except TypeError:
        n = 0
    if n > IDX_WIN_PKTS:
        return int(feat[IDX_WIN_PKTS])
    return int(feat[0])


def perturbed_attack_copies(X_attack):
    """Deterministic one-sided perturbations of attack rows (v2).

    For each attack row (18-wide v2 row) generate, in order:
    - len copies for dl in PERTURB_LEN_DELTAS (64, 128, 256):
      f1 (ewma_pkt_len) += dl; f2 (win_min_pkt_len) += dl;
      f3 (win_max_pkt_len) += dl; f4 (win_pkt_len_span) unchanged;
      f0 (win_bytes) += dl * max(f6, 1) with f6 = win_pkts;
      f5 (win_small_pkt_cnt) = 0 if (original f1 + dl) > 100
      else unchanged.
    - jitter copies for dt in PERTURB_JITTER_DELTAS_US
      (50000, 200000): f8 (ewma_iat_us) += dt;
      f9 (win_min_iat_us) += dt; f10 (win_max_iat_us) += dt;
      f7 (win_duration_us) += dt * max(f6, 1);
      f11 (win_iat_span_us) unchanged.
    All other features are copied unchanged. Returns an int64
    array of shape (5*n, 18) (len copies grouped by dl first),
    or shape (0, 18) for an empty input.
    """
    Xa = np.asarray(X_attack, dtype=np.int64)
    if Xa.size == 0:
        return np.zeros((0, NUM_FEATURES), dtype=np.int64)
    if Xa.ndim != 2 or Xa.shape[1] != NUM_FEATURES:
        raise ValueError("X_attack must have shape (n, 18)")
    pkts = np.maximum(Xa[:, IDX_WIN_PKTS], 1)
    copies = []
    for dl in PERTURB_LEN_DELTAS:
        c = Xa.copy()
        c[:, 1] += int(dl)
        c[:, 2] += int(dl)
        c[:, 3] += int(dl)
        c[:, 0] += int(dl) * pkts
        c[:, 5] = np.where(Xa[:, 1] + int(dl) > 100, 0, c[:, 5])
        copies.append(c)
    for dt in PERTURB_JITTER_DELTAS_US:
        c = Xa.copy()
        c[:, 8] += int(dt)
        c[:, 9] += int(dt)
        c[:, 10] += int(dt)
        c[:, 7] += int(dt) * pkts
        copies.append(c)
    return np.vstack(copies).astype(np.int64, copy=False)


_perturbed_attack_copies = perturbed_attack_copies


def _resolve_single_tree_nodes(tree_or_nodes):
    """(nodes, leaf_labels_explicit) for a tree object or node list.

    A CostAwareRobustTree trained by train_single_tree carries
    single_tree_labeled_; a bare CostAwareRobustTree has all-zero
    leaf_class fields and is reported as not explicit (callers then
    derive the majority class from n_attack/n). Explicit node
    dicts (e.g. baselines/tier2 node lists) are trusted as labeled.
    """
    if isinstance(tree_or_nodes, CostAwareRobustTree):
        return list(tree_or_nodes.nodes_), bool(
            getattr(tree_or_nodes, "single_tree_labeled_", False))
    nodes_attr = getattr(tree_or_nodes, "nodes_", None)
    if nodes_attr is not None:
        return list(nodes_attr), bool(
            getattr(tree_or_nodes, "single_tree_labeled_", False))
    return list(tree_or_nodes), True


def _single_tree_leaf_class(node, labeled):
    if labeled:
        return int(node.get("leaf_class", 0))
    wn = float(node.get("w_n", 0) or 0)
    wa = float(node.get("w_attack", 0) or 0)
    if wn > 0:
        return 1 if (wa / wn) > 0.5 else 0
    n = float(node.get("n", 0) or 0)
    na = float(node.get("n_attack", 0) or 0)
    if n > 0:
        return 1 if (na / n) > 0.5 else 0
    return int(node.get("leaf_class", 0))


def train_single_tree(X, y, allowed_features=None, max_depth_edges=8,
                      lam=1.5, robust=True, sample_weight=None,
                      min_gain=0.001, min_samples_leaf=5, max_nodes=1024):
    """Train one cost-aware robust tree and label its leaves.

    Thin wrapper over CostAwareRobustTree: leaves are labeled by
    weighted-majority attack fraction (class 1 iff p_attack > 0.5,
    score via _leaf_score) so the returned tree predicts and
    exports sensibly as a standalone single tree. Returns the
    fitted CostAwareRobustTree (with single_tree_labeled_ set).

    sample_weight is passed through to CostAwareRobustTree.fit.
    AdvTrain callers must weight each perturbed copy 1/5 (0.2):
    perturbed_attack_copies emits 5 copies per attack row, so
    weight 0.2 makes the five copies together count as one
    original row; unweighted copies give attack perturbations
    5x mass and poison leaf purities toward p_attack ~ 1.
    """
    tree = CostAwareRobustTree(
        max_depth_edges=int(max_depth_edges),
        allowed_features=(list(range(NUM_FEATURES))
                        if allowed_features is None
                        else list(allowed_features)),
        lam=float(lam), robust=bool(robust), min_gain=float(min_gain),
        min_samples_leaf=int(min_samples_leaf), max_nodes=int(max_nodes))
    tree.fit(X, y, sample_weight=sample_weight)
    for node in tree.nodes_:
        if int(node.get("is_leaf", 0)):
            wn = float(node.get("w_n", 0) or 0)
            wa = float(node.get("w_attack", 0) or 0)
            if wn > 0:
                p = wa / wn
            else:
                n = float(node.get("n", 0) or 0)
                na = float(node.get("n_attack", 0) or 0)
                p = (na / n) if n > 0 else 0.0
            node["leaf_class"] = 1 if p > 0.5 else 0
            node["leaf_score"] = _leaf_score(p)
        else:
            node["leaf_class"] = 0
            node["leaf_score"] = 0
    tree.single_tree_labeled_ = True
    return tree


def predict_single_tree(tree_or_nodes, feat):
    """Predict with a single tree (tree object or flat node list).

    Mirrors c_tree_eval (og_eval_tree_array): at most
    SINGLE_TREE_MAX_VISITS (12) node visits, feat <= threshold goes
    left, exhaustion or an out-of-range feature id returns 0.
    """
    nodes, labeled = _resolve_single_tree_nodes(tree_or_nodes)
    if not nodes:
        return 0
    idx = 0
    for _ in range(SINGLE_TREE_MAX_VISITS):
        if idx < 0 or idx >= len(nodes):
            return 0
        node = nodes[idx]
        if int(node.get("is_leaf", 0)):
            return int(_single_tree_leaf_class(node, labeled))
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= len(feat):
            return 0
        if int(feat[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return 0


def export_single_tree_csv(tree, path):
    """Write a c_tree_eval-compatible single-tree model CSV.

    Format learned from data_plane/c_tree_eval.c (og_parse_model)
    and models/phase3/vanilla.csv: header
    node_id,feature_id,is_leaf,leaf_class,left_child,right_child,
    threshold with exactly 7 integer fields per row in flat node
    order (node_id sequential from 0; leaf rows carry feature_id
    0 and zeroed children/threshold). Feature ids are written
    AS-IS (v2 ids 0..17): today's c_tree_eval.c still parses the
    legacy 12-feature flows columns, so 18-mode support (model
    feature ids > 11 against v2 flows columns) lands with the
    c_tree_eval.c update in the T1b brief; this exporter
    deliberately does not remap ids, which would change semantics.
    Leaf classes: explicit labels are used as-is; a bare
    CostAwareRobustTree (all-zero leaf_class after fit) is exported
    with weighted-majority leaf classes derived from its counts.
    """
    nodes, labeled = _resolve_single_tree_nodes(tree)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["node_id", "feature_id", "is_leaf", "leaf_class",
                    "left_child", "right_child", "threshold"])
        for i, nd in enumerate(nodes):
            if int(nd.get("is_leaf", 0)):
                cls = _single_tree_leaf_class(nd, labeled)
                w.writerow([i, 0, 1, int(cls), 0, 0, 0])
            else:
                w.writerow([i, int(nd.get("feature_id", 0)), 0,
                            int(nd.get("leaf_class", 0)),
                            int(nd.get("left_child", 0)),
                            int(nd.get("right_child", 0)),
                            int(nd.get("threshold", 0))])


class OrthoGuardTrainer:
    def __init__(self, bidir=True, lam=1.5, min_gain=0.001,
                 tier1_min_samples_leaf=5, lam_t1=None, lam_t2=None,
                 eps_t1=1.0, leaf_escape_budget=0.05, mtd=True,
                 eps_grid=(0.0, 0.02, 0.05, 0.10), pareto=True):
        self.bidir = bool(bidir)
        self.lam_t2 = float(lam if lam_t2 is None else lam_t2)
        self.lam = self.lam_t2
        self.lam_t1 = float(0.0 if lam_t1 is None else lam_t1)
        self.min_gain = float(min_gain)
        self.tier1_min_samples_leaf = int(tier1_min_samples_leaf)
        # Tier1 robust danger-band scale (EPSILON tables x eps_t1,
        # still capped at 5% of the node feature range in
        # _best_split) and the per-leaf perturbed-escape demotion
        # budget used by calibrate().
        self.eps_t1 = max(0.0, float(eps_t1))
        self.eps_t1_ = self.eps_t1
        # Tier1 Pareto sweep over calibration eps fractions:
        # eps_scale = eps_frac * 20 (0->0, .02->0.4, .05->1.0,
        # .10->2.0) in calibrate() when pareto=True. Appended
        # kwargs keep positional compatibility for older callers.
        self.eps_grid = tuple(float(v) for v in eps_grid)
        self.eps_grid_ = self.eps_grid
        self.pareto = bool(pareto)
        self.pareto_ = self.pareto
        self.eps_t1_frac_ = None
        self.eps_t1_scale_ = float(self.eps_t1)
        self.leaf_escape_budget = float(leaf_escape_budget)
        if not (0.0 <= self.leaf_escape_budget <= 1.0):
            raise ValueError("leaf_escape_budget must be in [0, 1]")
        # Normalized-consensus weights: OG-MTD 30/10 (total 50) when
        # mtd=True, NoMTD 10/10 (total 30) when mtd=False. Re-derived
        # from self.mtd at fit() time.
        self.mtd = bool(mtd)
        if self.mtd:
            self.sticky_weight_ = 30
            self.other_weight_ = 10
        else:
            self.sticky_weight_ = 10
            self.other_weight_ = 10
        self.sticky_weight = self.sticky_weight_
        self.other_weight = self.other_weight_
        # Structural guard: the three expert views consulted by
        # _expert_subsets() must be pairwise (and internally)
        # disjoint; a corrupted view table is a hard error.
        _views = [list(VIEW0_PAYLOAD), list(VIEW1_TEMPORAL),
                  list(VIEW2_BIDIR if self.bidir else VIEW2_UNIDIR)]
        _seen = set()
        for _v in _views:
            for _f in _v:
                if int(_f) in _seen:
                    raise ValueError(
                        "tier2 expert views must be pairwise disjoint")
                _seen.add(int(_f))
        self._fit_X = None
        self._fit_y = None
        self._fit_weights = None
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
        # Exactly [VIEW0_PAYLOAD, VIEW1_TEMPORAL, VIEW2_BIDIR] (or
        # VIEW2_UNIDIR when bidir=False); disjointness is asserted
        # structurally in __init__.
        return [list(VIEW0_PAYLOAD), list(VIEW1_TEMPORAL),
                list(VIEW2_BIDIR if self.bidir else VIEW2_UNIDIR)]

    def _fit_tier1(self, eps_scale, X=None, y=None, weights=None):
        """Fit ONLY the tier1 tree at eps_scale on training rows.

        With X=None the rows stored by fit() (post bidir-zeroing,
        with their resolved family/sample weights) are refit;
        calibrate() uses this for each Pareto eps point so tier2
        trees stay untouched. Initial leaf labels come from pooled
        TRAINING purity (TIER1_P_BENIGN / TIER1_P_ATTACK gates,
        weighted when weights are present); calibrate() relabels
        leaves by all-rows calibration purity before export.
        """
        if X is None:
            if getattr(self, "_fit_X", None) is None or getattr(self, "_fit_y", None) is None:
                raise ValueError("_fit_tier1 requires stored training rows (call fit first)")
            X = self._fit_X
            y = self._fit_y
            if weights is None:
                weights = getattr(self, "_fit_weights", None)
        if y is None:
            raise ValueError("_fit_tier1 requires y when X is given")
        Xarr = np.asarray(X, dtype=np.int64)
        yarr = np.asarray(y, dtype=np.int64).reshape(-1)
        weighted = weights is not None
        t1 = CostAwareRobustTree(
            max_depth_edges=3,
            allowed_features=list(TIER1_ALLOWED_FEATURES),
            lam=self.lam_t1, robust=True, min_gain=self.min_gain,
            min_samples_leaf=self.tier1_min_samples_leaf, max_nodes=32,
            eps_scale=max(0.0, float(eps_scale)))
        t1.fit(Xarr, yarr, sample_weight=weights)
        # Initial labels only, from pooled TRAINING purity.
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
        return t1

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
        # Normalized-consensus weights from the mtd flag (OG-MTD
        # 30/10 vs NoMTD 10/10); stored for predict/calibrate.
        if bool(getattr(self, "mtd", True)):
            self.sticky_weight_ = 30
            self.other_weight_ = 10
        else:
            self.sticky_weight_ = 10
            self.other_weight_ = 10
        self.sticky_weight = self.sticky_weight_
        self.other_weight = self.other_weight_
        self.eps_t1_ = float(getattr(self, "eps_t1", 1.0))
        # A fresh fit invalidates any prior calibration defaults.
        self.min_pkts_to_eval_ = 4
        self.tier2_threshold_ = 0
        self.calibration_ = None
        if not self.bidir:
            X[:, 15] = 0
            X[:, 16] = 0
            X[:, 17] = 0
        # Tier 1 (max 3 edges = 4 visits, eval bound in BPF).
        # v2 tier1 restricted to TIER1_ALLOWED_FEATURES =
        # [0..11, 13, 14] (manipulable ingress payload/temporal
        # features plus win_psh/win_ack counters). Excluded:
        # handshake_rtt_us (12, implausible to forge faster than
        # the real RTT, but unavailable/one-sided at first eval)
        # and the srv features 15..17 (server-coupled; they remain
        # available to Tier-2 expert 2 in bidir mode via
        # _expert_subsets). Exported tier1 CSV node feature ids
        # remain global v2 ids.
        # Always robust (one-sided danger band from the EPSILON
        # tables, scaled by eps_t1 and capped at 5% of each node
        # feature range in _best_split) with lam_t1 (default 0.0
        # when lam_t1=None); calibrate() additionally demotes
        # CLEAR_BENIGN leaves whose perturbed-attack escape
        # rate exceeds leaf_escape_budget.
        # Store the exact training rows/weights (after bidir
        # zeroing) so calibrate() can refit tier1 alone at other
        # eps_scale values via _fit_tier1 without touching tier2.
        self._fit_X = X.copy()
        self._fit_y = np.asarray(y, dtype=np.int64).reshape(-1).copy()
        self._fit_weights = (None if weights is None
                             else np.asarray(weights, dtype=np.float64).reshape(-1).copy())
        t1 = self._fit_tier1(float(getattr(self, "eps_t1", 1.0)))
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
            "mtd": bool(getattr(self, "mtd", True)),
            "sticky_weight": int(self.sticky_weight_),
            "other_weight": int(self.other_weight_),
            "eps_t1": float(getattr(self, "eps_t1", 1.0)),
            "leaf_escape_budget": float(
                getattr(self, "leaf_escape_budget", 0.05)),
            "pareto": bool(getattr(self, "pareto", True)),
            "eps_grid": [float(v) for v in getattr(self, "eps_grid", ())],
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

    def predict_tier2(self, feat, expert_id, sticky_weight=None,
                      other_weight=None, threshold=None):
        """Tier2 consensus for one row; None args default to the
        stored MTD weights (sticky_weight_/other_weight_, set at
        fit) and the calibrated tier2 threshold (0 before
        calibration)."""
        if sticky_weight is None:
            sticky_weight = int(getattr(self, "sticky_weight_", 30))
        if other_weight is None:
            other_weight = int(getattr(self, "other_weight_", 10))
        if threshold is None:
            threshold = int(getattr(self, "tier2_threshold_", 0))
        return eval_tier2_all(self.tier2_by_expert, feat, expert_id,
                              int(sticky_weight), int(other_weight),
                              int(threshold))

    def _cascade_predict_calibrated(self, feat, expert_id, min_pkts,
                                    threshold, sticky_weight=None,
                                    other_weight=None):
        """Cascade final label for calibration: rows whose
        win_pkts (feature 6) is below min_pkts are never evaluated
        live and predict benign (0); evaluated rows go tier1
        leaf0->0, leaf1->1 (calibrated leaf classes), leaf2->tier2
        normalized consensus with the given vote threshold and
        the stored MTD weights (unless explicitly overridden)."""
        if sticky_weight is None:
            sticky_weight = int(getattr(self, "sticky_weight_", 30))
        if other_weight is None:
            other_weight = int(getattr(self, "other_weight_", 10))
        if _pkt_count_of(feat) < int(min_pkts):
            return 0
        t1 = eval_tier1_nodes(self.tier1_nodes, feat)
        if t1 == 0:
            return 0
        if t1 == 1:
            return 1
        soft = eval_tier2_all(self.tier2_by_expert, feat, expert_id,
                              int(sticky_weight), int(other_weight),
                              int(threshold))
        return int(soft["is_attack"])

    def calibrate(self, X_cal, y_cal, fam_cal, expert_ids_cal=None,
                  flow_keys=None, alpha_fpr=0.025):
        """Flow-grouped-split, all-rows FPR-constrained calibration.

        Positional compat with the previous
        (X_val, y_val, families_val, expert_ids_val) call form is
        kept; keyword callers must use the new names.

        ROW SEMANTICS (Phase 7D-1): calibration rows are ALL
        calibration snapshots with win_pkts (feature 6) >= the
        candidate min_pkts gate -- every horizon counts. This is
        deliberately identical to evaluation row semantics (all
        horizons are scored live), so there is no first-eval
        selection anywhere in calibration: leaf purity labeling,
        demotion metrics, subgroup FPRs, and the tier2 threshold
        sweep are all computed over all evaluated rows. (The old
        first-eval-per-flow selection hid late-horizon benign rows
        that cross tier1 splits into attack leaves, inflating live
        FPR; flow-grouped train/calibration splits upstream already
        prevent same-flow leakage, so grouping rows here would
        only bias the estimates.) flow_keys is still accepted and
        length-validated for caller compatibility, but it no
        longer selects rows. Tier1 labels come from ALL-ROWS
        calibration purity (family_sample_weights over all
        calibration rows, routed evaluated rows only): leaf 0 iff
        weighted benign fraction >= p_ben and raw routed count
        >= TIER1_N_MIN, leaf 1 iff weighted attack fraction
        >= p_atk and raw >= TIER1_N_MIN, else 2. Tier1 candidate
        sweep per eps point: p_ben in
        {0.80,0.85,0.88,0.90,0.92,0.95,0.97} x p_atk in
        {0.95,0.97,0.99} x min_pkts in {4,5,6}.

        ESCAPE-RATE DEMOTION (Phase 7C definition): perturbed
        copies of every calibration attack row (y==1) are
        generated deterministically (perturbed_attack_copies:
        5 copies per attack row; len padding dl in (64,128,256)
        and jitter dt in (50000,200000) us). For each tier1 leaf
        the escape rate is the UNWEIGHTED fraction
            (# perturbed copies landing in leaf)
            / (total perturbed copies)
        (copy weight is irrelevant here). A purity
        CLEAR_BENIGN leaf is demoted to UNCERTAIN (2) iff its
        escape rate exceeds leaf_escape_budget (default 0.05).
        leaf_escape_rates records that rate for each
        pre-demotion CLEAR_BENIGN leaf, and
        overall_perturbed_tier1_escape is the fraction of
        copies landing in ANY post-demotion CLEAR_BENIGN leaf
        (copies in clear leaves / total copies). For diagnosis
        only (NOT used for demotion), each candidate also
        records leaf_posteriors_diagnostic =
        W_copies_in_leaf / (W_copies_in_leaf + benign_rows),
        with copy weight 0.2 (five copies = one original row)
        and benign_rows the raw count of clean benign
        calibration rows (all horizons, win_pkts >= candidate
        min_pkts) routed to the leaf; the legacy
        leaf_escape_posteriors / leaf_posteriors keys are kept
        as aliases of that diagnostic.

        TIER1 PARETO SWEEP (pareto=True, default): for each
        eps_frac in self.eps_grid (default 0.0, 0.02, 0.05, 0.10)
        tier1 ONLY is refit via _fit_tier1 with
        eps_scale = eps_frac * 20 (0->0, .02->0.4, .05->1.0,
        .10->2.0) on the stored training rows; tier2 trees are
        unchanged. Each refit is purity-labeled (all-rows) and
        escape-rate-demoted, its best inner (p_ben, p_atk,
        min_pkts) candidate is chosen by the robust rule below,
        and a Pareto row {eps_frac, eps_scale, clean_offload,
        perturbed_escape, tier1_fast_drop_fpr, demoted_leaves,
        clear_benign_leaves} is recorded where clean_offload is
        benign evaluated rows in CLEAR_BENIGN / benign evaluated,
        perturbed_escape is copies landing in any CLEAR_BENIGN
        leaf / total copies (copies weighted equally), and
        tier1_fast_drop_fpr is benign evaluated rows in
        CLEAR_ATTACK / benign evaluated. Selection: feasible
        means perturbed_escape <= 0.05 AND tier1_fast_drop_fpr
        <= 0.01; among ALL feasible rows (including eps_frac == 0)
        pick max clean_offload (tie: larger eps_frac); else pick the row
        minimizing total violation (perturbed_escape excess over
        0.05 plus fastdrop excess over 0.01) and record
        feasible_tier1=False. The selected refit becomes
        self.tier1_tree / self.tier1_nodes, and the tier2 sweep
        proceeds with its final labels. calibration_ records
        tier1_pareto (full table), eps_t1_frac, eps_t1_scale and
        the feasible flags. With pareto=False there is a single
        pass at the configured self.eps_t1 (legacy path, now with
        escape-rate demotion and all-rows semantics).

        Inner candidate selection (per eps point): a candidate
        is robust-feasible iff the strict clean tier holds
        (pooled benign fastdrop FPR <= 0.01 AND every benign
        subgroup FPR <= 0.01 AND clean attack escape <= 0.05)
        AND overall_perturbed_tier1_escape <= 0.05 AND
        tier1_fast_drop_fpr <= 0.01 over all evaluated rows.
        Among robust-feasible candidates maximize evaluated
        pooled benign offload, tie-break LOWER p_ben+p_atk then
        smaller min_pkts. If none, minimize total violation
        max(0,overall_perturbed-0.05) + max(0,fastdrop-0.01)
        + max(0,clean_escape-0.05) +
        max(0,max_subgroup_fpr-0.01) (then maximizing offload,
        then the same tie-breaks); that chosen candidate is not
        robust-feasible (tier1_robust_feasible records this;
        feasible_tier1 additionally requires the Pareto-row
        feasibility above when pareto=True). Tier2 sweep:
        thresholds 10..300 step 5 in the NORMALIZED consensus
        scale, over ALL evaluated rows; feasible iff pooled
        benign cascade FPR <= alpha_fpr (default 0.025) AND
        every benign subgroup FPR <= alpha AND evaluated attack
        recall >= 0.70; among feasible maximize recall,
        tie-break lowest threshold. The full tier2 sweep list
        is persisted as calibration_["tier2_candidates"].
        Fallbacks are documented in the candidates.
        """
        if self.tier1_tree is None or not self.tier1_nodes:
            raise ValueError("calibrate requires a fitted trainer")
        Xv = np.asarray(X_cal, dtype=np.int64)
        yv = np.asarray(y_cal, dtype=np.int64).reshape(-1)
        if Xv.ndim != 2 or Xv.shape[1] != NUM_FEATURES:
            raise ValueError("X_cal must have shape (n, 18)")
        n_val = int(len(yv))
        if len(Xv) != n_val or len(Xv) == 0:
            raise ValueError("X_cal/y_cal length mismatch or empty")
        fams = [str(f) for f in list(fam_cal)]
        if len(fams) != n_val:
            raise ValueError("fam_cal length mismatch")
        if expert_ids_cal is None:
            exps = np.zeros((n_val,), dtype=np.int64)
        else:
            exps = np.asarray(expert_ids_cal, dtype=np.int64).reshape(-1)
            if len(exps) != n_val:
                raise ValueError("expert_ids_cal length mismatch")
        if flow_keys is None:
            flow_list = [str(i) for i in range(n_val)]
        else:
            flow_list = [str(k) for k in list(flow_keys)]
            if len(flow_list) != n_val:
                raise ValueError("flow_keys length mismatch")
        alpha_fpr = float(alpha_fpr)
        escape_budget = float(getattr(self, "leaf_escape_budget", 0.05))
        pareto_mode = bool(getattr(self, "pareto", True))
        configured_eps = float(getattr(self, "eps_t1", 1.0))
        if pareto_mode:
            eps_points = [(float(v), float(v) * 20.0)
                          for v in getattr(self, "eps_grid", ())]
            if not eps_points:
                eps_points = [(configured_eps / 20.0, configured_eps)]
        else:
            eps_points = [(configured_eps / 20.0, configured_eps)]
        # Family weights over ALL calibration rows (all horizons);
        # routed evaluated subsets inherit each row weight.
        val_weights = family_sample_weights(fams, yv)
        # Perturbed copies of every calibration attack row. Raw
        # (unweighted) copy counts drive the escape-rate
        # demotion and the Pareto perturbed_escape; copy weight
        # 0.2 (5 copies = 1 original) is used only for the
        # diagnostic posterior below.
        _atk_rows = Xv[yv == 1] if int((yv == 1).sum()) > 0 else np.zeros(
            (0, NUM_FEATURES), dtype=np.int64)
        _perturbed = perturbed_attack_copies(_atk_rows)
        pert_total = int(len(_perturbed))
        copy_weight = 0.2

        def _tree_for_eps(eps_scale):
            if not pareto_mode:
                return self.tier1_tree
            if getattr(self, "_fit_X", None) is not None:
                return self._fit_tier1(float(eps_scale))
            if float(eps_scale) == configured_eps and self.tier1_tree is not None:
                # Trainer not fitted through fit() in this process
                # (no stored rows): copy the current tier1 tree so
                # other eps evaluations cannot mutate it.
                obj = CostAwareRobustTree(
                    max_depth_edges=3,
                    allowed_features=list(TIER1_ALLOWED_FEATURES),
                    lam=self.lam_t1, robust=True, min_gain=self.min_gain,
                    min_samples_leaf=self.tier1_min_samples_leaf,
                    max_nodes=32, eps_scale=float(eps_scale))
                obj.nodes_ = [dict(nd) for nd in self.tier1_nodes]
                obj.n_nodes_ = int(len(obj.nodes_))
                obj.depth_edges_ = int(getattr(self.tier1_tree, "depth_edges_", 0))
                return obj
            raise ValueError(
                "calibrate Pareto refit requires stored training rows from fit()")

        def _evaluate_tree(nodes_eps, eps_frac, eps_scale):
            leaf_ids_all = [idx for idx, nd in enumerate(nodes_eps)
                            if int(nd.get("is_leaf", 0))]
            leaf_set = set(int(v) for v in leaf_ids_all)
            leaf_of = np.full((n_val,), -1, dtype=np.int64)
            for _i in range(n_val):
                leaf_of[_i] = int(_tier1_leaf_id(nodes_eps, Xv[_i]))
            pert_counts = {}
            pert_weighted = {}
            for _row in _perturbed:
                _lid = int(_tier1_leaf_id(nodes_eps, _row))
                if _lid in leaf_set:
                    pert_counts[_lid] = pert_counts.get(_lid, 0) + 1
                    pert_weighted[_lid] = pert_weighted.get(_lid, 0.0) + copy_weight

            def _label_from_stats(stats, leaf_id, p_ben, p_atk):
                if int(leaf_id) not in leaf_set:
                    return 2
                wb, wa, raw = stats.get(int(leaf_id), (0.0, 0.0, 0))
                tot = float(wb) + float(wa)
                if tot <= 0 or int(raw) < TIER1_N_MIN:
                    return 2
                if (float(wb) / tot) >= float(p_ben):
                    return 0
                if (float(wa) / tot) >= float(p_atk):
                    return 1
                return 2

            candidates = []
            leaf_stats_by_min = {}
            for min_pkts in (4, 5, 6):
                stats = {}
                benign_by_leaf = {}
                ben_leaf_fam = {}
                atk_by_leaf = {}
                ben_total_by_fam = {}
                ben_total = 0
                atk_total = 0
                unresolved_ben = 0
                unresolved_atk = 0
                for _i in range(n_val):
                    if int(Xv[_i, IDX_WIN_PKTS]) < int(min_pkts):
                        continue
                    _lid = int(leaf_of[_i])
                    _is_ben = int(yv[_i]) == 0
                    if _is_ben:
                        ben_total += 1
                        ben_total_by_fam[fams[_i]] = ben_total_by_fam.get(fams[_i], 0) + 1
                    else:
                        atk_total += 1
                    if _lid not in leaf_set:
                        if _is_ben:
                            unresolved_ben += 1
                        else:
                            unresolved_atk += 1
                        continue
                    ent = stats.setdefault(_lid, [0.0, 0.0, 0])
                    if _is_ben:
                        ent[0] += float(val_weights[_i])
                        benign_by_leaf[_lid] = benign_by_leaf.get(_lid, 0) + 1
                        _fd = ben_leaf_fam.setdefault(_lid, {})
                        _fd[fams[_i]] = _fd.get(fams[_i], 0) + 1
                    else:
                        ent[1] += float(val_weights[_i])
                        atk_by_leaf[_lid] = atk_by_leaf.get(_lid, 0) + 1
                    ent[2] += 1
                leaf_stats_by_min[int(min_pkts)] = stats
                for p_ben in (0.80, 0.85, 0.88, 0.90, 0.92, 0.95, 0.97):
                    for p_atk in (0.95, 0.97, 0.99):
                        effective_labels = {}
                        leaf_escape_rates = {}
                        leaf_posteriors_diagnostic = {}
                        demoted_leaves = []
                        clear_benign_leaves = []
                        for _lid in leaf_ids_all:
                            _lid = int(_lid)
                            # Diagnostic only (never demotes): escape
                            # posterior with copy weight 0.2 vs the
                            # clean benign rows routed to this leaf.
                            _wcop = float(pert_weighted.get(_lid, 0.0))
                            _ben_leaf = int(benign_by_leaf.get(_lid, 0))
                            _denom = _wcop + float(_ben_leaf)
                            _post = (_wcop / _denom) if _denom > 0 else 0.0
                            leaf_posteriors_diagnostic[int(_lid)] = float(_post)
                            _lab = _label_from_stats(stats, _lid, p_ben, p_atk)
                            if _lab == 0:
                                # Phase 7C escape rate: unweighted
                                # fraction of ALL perturbed copies
                                # landing in this leaf. Demote iff
                                # this rate exceeds the budget.
                                _rate = (pert_counts.get(_lid, 0)
                                         / float(pert_total)) if pert_total else 0.0
                                leaf_escape_rates[int(_lid)] = float(_rate)
                                if _rate > escape_budget:
                                    _lab = 2
                                    demoted_leaves.append(int(_lid))
                                else:
                                    clear_benign_leaves.append(int(_lid))
                            effective_labels[int(_lid)] = int(_lab)
                        _pert_escape_num = sum(
                            pert_counts.get(_lid, 0)
                            for _lid, _lab2 in effective_labels.items()
                            if _lab2 == 0)
                        overall_perturbed_escape = (
                            _pert_escape_num / float(pert_total)
                            if pert_total else 0.0)
                        pooled_fp = 0
                        pooled_fd = 0
                        atk_escape = 0
                        fastdrop_by_fam = {}
                        fastpass_by_fam = {}
                        for _lid, _lab2 in effective_labels.items():
                            if _lab2 == 0:
                                pooled_fp += int(benign_by_leaf.get(_lid, 0))
                                atk_escape += int(atk_by_leaf.get(_lid, 0))
                                for _fam_name, _cnt in ben_leaf_fam.get(_lid, {}).items():
                                    fastpass_by_fam[_fam_name] = fastpass_by_fam.get(_fam_name, 0) + int(_cnt)
                            elif _lab2 == 1:
                                pooled_fd += int(benign_by_leaf.get(_lid, 0))
                                for _fam_name, _cnt in ben_leaf_fam.get(_lid, {}).items():
                                    fastdrop_by_fam[_fam_name] = fastdrop_by_fam.get(_fam_name, 0) + int(_cnt)
                        pooled_ev = int(ben_total)
                        atk_ev = int(atk_total)
                        pooled_fpr = (pooled_fd / float(pooled_ev)) if pooled_ev else 0.0
                        offload = (pooled_fp / float(pooled_ev)) if pooled_ev else 0.0
                        escape = (atk_escape / float(atk_ev)) if atk_ev else 0.0
                        benign_subgroups = {}
                        max_subgroup_fpr = 0.0
                        fpr_3g_t1 = pooled_fpr
                        for fam_name, ev_f in ben_total_by_fam.items():
                            if ev_f < 1:
                                continue
                            fd_f = int(fastdrop_by_fam.get(fam_name, 0))
                            rate_f = fd_f / float(ev_f)
                            if rate_f > max_subgroup_fpr:
                                max_subgroup_fpr = float(rate_f)
                            if fam_name == "benign_3g":
                                fpr_3g_t1 = float(rate_f)
                            benign_subgroups[fam_name] = {
                                "evaluated": int(ev_f),
                                "fastdrop": int(fd_f),
                                "fastdrop_fpr": float(rate_f),
                                "fastpass": int(fastpass_by_fam.get(fam_name, 0)),
                            }
                        fpr_ok_t1 = bool(pooled_fpr <= 0.01
                                         and max_subgroup_fpr <= 0.01)
                        feasible_005 = bool(fpr_ok_t1 and escape <= 0.05)
                        feasible_008 = bool(fpr_ok_t1 and escape <= 0.08)
                        robust_ok = bool(
                            overall_perturbed_escape <= OVERALL_PERTURBED_ESCAPE_MAX
                            and pooled_fpr <= TIER1_FASTDROP_FPR_MAX)
                        feasible_robust = bool(feasible_005 and robust_ok)
                        constraint_violation = float(
                            max(0.0, overall_perturbed_escape
                                - OVERALL_PERTURBED_ESCAPE_MAX)
                            + max(0.0, pooled_fpr - TIER1_FASTDROP_FPR_MAX)
                            + max(0.0, escape - 0.05)
                            + max(0.0, max_subgroup_fpr - TIER1_FASTDROP_FPR_MAX))
                        candidates.append({
                            "p_ben": float(p_ben), "p_atk": float(p_atk),
                            "min_pkts": int(min_pkts),
                            "eps_frac": float(eps_frac),
                            "eps_scale": float(eps_scale),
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
                            "feasible_robust": bool(feasible_robust),
                            "tier1_escape_relaxed": bool(feasible_008
                                                         and not feasible_005),
                            "overall_perturbed_tier1_escape": float(
                                overall_perturbed_escape),
                            "overall_perturbed_escape": float(
                                overall_perturbed_escape),
                            "tier1_fast_drop_fpr": float(pooled_fpr),
                            "leaf_escape_rates": dict(leaf_escape_rates),
                            "leaf_posteriors_diagnostic": dict(
                                leaf_posteriors_diagnostic),
                            "leaf_escape_posteriors": dict(
                                leaf_posteriors_diagnostic),
                            "leaf_posteriors": dict(
                                leaf_posteriors_diagnostic),
                            "demoted_leaves": list(demoted_leaves),
                            "clear_benign_leaves": list(clear_benign_leaves),
                            "benign_rows_by_leaf": {
                                int(k): int(v) for k, v in benign_by_leaf.items()},
                            "perturbed_weighted_by_leaf": {
                                int(k): float(v) for k, v in pert_weighted.items()},
                            "perturbed_copies_total": int(pert_total),
                            "perturbed_escape_ok": bool(
                                overall_perturbed_escape
                                <= OVERALL_PERTURBED_ESCAPE_MAX),
                            "fast_drop_fpr_ok": bool(
                                pooled_fpr <= TIER1_FASTDROP_FPR_MAX),
                            "constraint_violation": float(constraint_violation),
                            "effective_leaf_labels": dict(effective_labels),
                        })
            return candidates, leaf_stats_by_min, leaf_of

        def _choose_inner(cands):
            robust_feasible = [c for c in cands if c.get("feasible_robust")]
            if robust_feasible:
                chosen = sorted(
                    robust_feasible,
                    key=lambda c: (-c["offload_eval"],
                                   (c["p_ben"] + c["p_atk"]),
                                   c["min_pkts"]))[0]
                return chosen, True
            chosen = sorted(
                cands,
                key=lambda c: (c["constraint_violation"],
                               -c["offload_eval"],
                               (c["p_ben"] + c["p_atk"]),
                               c["min_pkts"]))[0]
            return chosen, False

        pareto_rows = []
        per_eps = []
        for eps_frac, eps_scale in eps_points:
            tree_eps = _tree_for_eps(eps_scale)
            nodes_eps = list(tree_eps.nodes_)
            cands_eps, stats_by_min_eps, _leaf_of_eps = _evaluate_tree(
                nodes_eps, eps_frac, eps_scale)
            chosen_inner, inner_feasible = _choose_inner(cands_eps)
            _esc_p = float(chosen_inner["overall_perturbed_tier1_escape"])
            _fd_p = float(chosen_inner["fastdrop_fpr_pooled"])
            _violation_p = float(max(0.0, _esc_p - 0.05)
                                 + max(0.0, _fd_p - 0.01))
            _pareto_feasible_row = bool(_esc_p <= 0.05 and _fd_p <= 0.01)
            pareto_rows.append({
                "eps_frac": float(eps_frac),
                "eps_scale": float(eps_scale),
                "clean_offload": float(chosen_inner["offload_eval"]),
                "perturbed_escape": float(_esc_p),
                "tier1_fast_drop_fpr": float(_fd_p),
                "demoted_leaves": list(chosen_inner.get("demoted_leaves", [])),
                "clear_benign_leaves": list(
                    chosen_inner.get("clear_benign_leaves", [])),
                "feasible": bool(_pareto_feasible_row),
                "feasible_pareto": bool(_pareto_feasible_row),
                "violation": float(_violation_p),
                "min_pkts": int(chosen_inner["min_pkts"]),
                "p_ben": float(chosen_inner["p_ben"]),
                "p_atk": float(chosen_inner["p_atk"]),
                "clean_escape": float(chosen_inner["escape_attack"]),
                "leaf_escape_rates": dict(
                    chosen_inner.get("leaf_escape_rates", {})),
                "leaf_posteriors_diagnostic": dict(
                    chosen_inner.get("leaf_posteriors_diagnostic",
                                     chosen_inner.get(
                                         "leaf_escape_posteriors", {}))),
                "leaf_escape_posteriors": dict(
                    chosen_inner.get("leaf_posteriors_diagnostic",
                                     chosen_inner.get(
                                         "leaf_escape_posteriors", {}))),
                "effective_leaf_labels": dict(
                    chosen_inner.get("effective_leaf_labels", {})),
            })
            per_eps.append({
                "eps_frac": float(eps_frac),
                "eps_scale": float(eps_scale),
                "tree": tree_eps,
                "nodes": nodes_eps,
                "candidates": cands_eps,
                "leaf_stats_by_min": stats_by_min_eps,
                "chosen": chosen_inner,
                "inner_feasible": bool(inner_feasible),
                "pareto_feasible": bool(_pareto_feasible_row),
            })
        if pareto_mode:
            _feasible_idx = [i for i, r in enumerate(pareto_rows) if r["feasible"]]
            if _feasible_idx:
                sel_idx = sorted(
                    _feasible_idx,
                    key=lambda i: (-float(pareto_rows[i]["clean_offload"]),
                                   -float(pareto_rows[i]["eps_frac"])))[0]
                pareto_feasible_selected = True
            else:
                sel_idx = sorted(
                    range(len(pareto_rows)),
                    key=lambda i: (float(pareto_rows[i]["violation"]),
                                   -float(pareto_rows[i]["clean_offload"]),
                                   -float(pareto_rows[i]["eps_frac"])))[0]
                pareto_feasible_selected = False
        else:
            sel_idx = 0
            pareto_feasible_selected = bool(pareto_rows[0]["feasible"])
        sel_entry = per_eps[int(sel_idx)]
        sel_row = pareto_rows[int(sel_idx)]
        chosen_t1 = sel_entry["chosen"]
        tier1_candidates = list(sel_entry["candidates"])
        leaf_stats_by_min = sel_entry["leaf_stats_by_min"]
        inner_robust_feasible = bool(sel_entry["inner_feasible"])
        if pareto_mode:
            feasible_tier1 = bool(pareto_feasible_selected
                                  and inner_robust_feasible)
        else:
            feasible_tier1 = bool(inner_robust_feasible)
        tier1_constraint_satisfied = bool(feasible_tier1)
        tier1_escape_relaxed = bool(
            (not inner_robust_feasible)
            and bool(chosen_t1.get("feasible_008"))
            and not bool(chosen_t1.get("feasible_005")))
        chosen_p_ben = float(chosen_t1["p_ben"])
        chosen_p_atk = float(chosen_t1["p_atk"])
        chosen_min_pkts = int(chosen_t1["min_pkts"])
        chosen_stats = leaf_stats_by_min.get(chosen_min_pkts, {})
        _chosen_effective = chosen_t1.get("effective_leaf_labels", {})
        # Final tier1 = selected Pareto refit with its chosen labels.
        self.tier1_tree = sel_entry["tree"]
        self.tier1_nodes = sel_entry["nodes"]
        nodes = self.tier1_nodes
        _leaf_set_final = set(
            idx for idx, nd in enumerate(nodes) if int(nd.get("is_leaf", 0)))
        for idx, nd in enumerate(nodes):
            if int(nd.get("is_leaf", 0)):
                if int(idx) in _chosen_effective:
                    nd["leaf_class"] = int(_chosen_effective[int(idx)])
                else:
                    _wb, _wa, _raw = chosen_stats.get(int(idx), (0.0, 0.0, 0))
                    _tot = float(_wb) + float(_wa)
                    if _tot > 0 and int(_raw) >= TIER1_N_MIN and (_wb / _tot) >= chosen_p_ben:
                        nd["leaf_class"] = 0
                    elif _tot > 0 and int(_raw) >= TIER1_N_MIN and (_wa / _tot) >= chosen_p_atk:
                        nd["leaf_class"] = 1
                    else:
                        nd["leaf_class"] = 2
            else:
                nd["leaf_class"] = 0
        self.min_pkts_to_eval_ = chosen_min_pkts
        sel_eps_frac = float(sel_row["eps_frac"])
        sel_eps_scale = float(sel_row["eps_scale"])
        self.eps_t1_frac_ = float(sel_eps_frac)
        self.eps_t1_scale_ = float(sel_eps_scale)
        self.eps_t1_ = float(sel_eps_scale)

        # Tier2 sweep over ALL evaluated rows (all horizons).
        flow_evals = []
        for _i in range(n_val):
            if int(Xv[_i, IDX_WIN_PKTS]) < int(chosen_min_pkts):
                continue
            c = eval_tier1_nodes(nodes, Xv[_i])
            score = None
            if c == 2:
                soft = eval_tier2_all(
                    self.tier2_by_expert, Xv[_i], int(exps[_i]),
                    int(getattr(self, "sticky_weight_", 30)),
                    int(getattr(self, "other_weight_", 10)), 0)
                score = int(soft["norm_score"])
            flow_evals.append((_i, int(yv[_i]), fams[_i], int(c), score))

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
            benign_subgroups_t2 = {}
            max_subgroup_fpr_t2 = 0.0
            ev_n_t2 = 0
            ev_3_t2 = 0
            fp_3_t2 = 0
            fp_n_t2 = 0
            for fam_name, (ev_f, fp_f) in per_benign.items():
                if ev_f < 1:
                    continue
                rate_f = fp_f / float(ev_f)
                if rate_f > max_subgroup_fpr_t2:
                    max_subgroup_fpr_t2 = float(rate_f)
                if fam_name == "benign_normal":
                    ev_n_t2 = int(ev_f)
                    fp_n_t2 = int(fp_f)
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
            fpr_normal_true = (fp_n_t2 / float(ev_n_t2)) if ev_n_t2 else float(pooled_fpr_t2)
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
                "tau": int(thr),
                "fpr_pooled": float(pooled_fpr_t2),
                "fpr_normal": float(pooled_fpr_t2),
                "fpr_benign_normal": float(fpr_normal_true),
                "fpr_3g": float(fpr_3_t2),
                "fpr_benign_3g": float(fpr_3_t2),
                "max_subgroup_fpr": float(max_subgroup_fpr_t2),
                "evaluated_normal": int(ev_n_t2),
                "evaluated_3g": int(ev_3_t2),
                "evaluated_pooled": int(pooled_ev),
                "attack_recall": float(recall),
                "recall": float(recall),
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
        _sticky_w = int(getattr(self, "sticky_weight_", 30))
        _other_w = int(getattr(self, "other_weight_", 10))
        _posteriors = dict(chosen_t1.get(
            "leaf_posteriors_diagnostic",
            chosen_t1.get("leaf_escape_posteriors", {})))
        _clear_benign = list(chosen_t1.get("clear_benign_leaves", []))
        base = {
            "min_pkts_to_eval": chosen_min_pkts,
            "tier1_p_ben": chosen_p_ben,
            "p_ben": chosen_p_ben,
            "tier1_p_atk": chosen_p_atk,
            "tier2_vote_threshold": chosen_thr,
            "threshold": chosen_thr,
            "sticky_weight": _sticky_w,
            "other_weight": _other_w,
            "sticky_weight_x10": _sticky_w,
            "mtd": bool(getattr(self, "mtd", True)),
            "eps_t1": float(configured_eps),
            "eps_t1_frac": float(sel_eps_frac),
            "eps_t1_scale": float(sel_eps_scale),
            "eps_t1_selected_scale": float(sel_eps_scale),
            "eps_grid": [float(v) for v in getattr(self, "eps_grid", ())],
            "pareto": bool(pareto_mode),
            "tier1_pareto_feasible": bool(pareto_feasible_selected),
            "pareto_feasible": bool(pareto_feasible_selected),
            "feasible_tier1": bool(feasible_tier1),
            "feasible_tier2": bool(feasible_tier2),
            "tier1_constraint_satisfied": bool(tier1_constraint_satisfied),
            "tier1_robust_feasible": bool(inner_robust_feasible),
            "tier1_offload_eval": float(chosen_t1["offload_eval"]),
            "clean_offload": float(chosen_t1["offload_eval"]),
            "offload": float(chosen_t1["offload_eval"]),
            "tier1_escape_rate": float(chosen_t1["escape_attack"]),
            "overall_perturbed_tier1_escape": float(
                chosen_t1["overall_perturbed_tier1_escape"]),
            "overall_perturbed_escape": float(
                chosen_t1["overall_perturbed_tier1_escape"]),
            "perturbed_escape": float(
                chosen_t1["overall_perturbed_tier1_escape"]),
            "tier1_fast_drop_fpr": float(chosen_t1["fastdrop_fpr_pooled"]),
            "leaf_escape_rates": dict(chosen_t1.get("leaf_escape_rates", {})),
            "leaf_posteriors_diagnostic": dict(_posteriors),
            "leaf_escape_posteriors": dict(_posteriors),
            "leaf_posteriors": dict(_posteriors),
            "demoted_leaves": list(chosen_t1.get("demoted_leaves", [])),
            "clear_benign_leaves": list(_clear_benign),
            "perturbed_copies_total": int(pert_total),
            "tier1_escape_relaxed": bool(tier1_escape_relaxed),
            "tier2_attack_recall": float(chosen_t2["attack_recall"]),
            "benign_subgroups": dict(chosen_benign_subgroups_t1),
            "tier2_benign_subgroups": dict(chosen_benign_subgroups_t2),
            "calibration_row_semantics": "all-rows",
            "tier1_pareto": pareto_rows,
            "tier2_candidates": tier2_candidates,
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
                "overall_perturbed_tier1_escape": float(
                    chosen_t1["overall_perturbed_tier1_escape"]),
                "tier1_fast_drop_fpr": float(
                    chosen_t1["fastdrop_fpr_pooled"]),
                "leaf_escape_rates": dict(
                    chosen_t1.get("leaf_escape_rates", {})),
                "leaf_posteriors_diagnostic": dict(_posteriors),
                "leaf_escape_posteriors": dict(_posteriors),
                "leaf_posteriors": dict(_posteriors),
                "demoted_leaves": list(chosen_t1.get("demoted_leaves", [])),
                "clear_benign_leaves": list(_clear_benign),
                "eps_t1_frac": float(sel_eps_frac),
                "eps_t1_scale": float(sel_eps_scale),
                "tier1_pareto_feasible": bool(pareto_feasible_selected),
                "tier1_constraint_satisfied": bool(
                    tier1_constraint_satisfied),
                "sticky_weight": _sticky_w,
                "other_weight": _other_w,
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
                "evaluated_rows": int(len(flow_evals)),
                "unevaluated_flows": int(n_val - len(flow_evals)),
                "unevaluated_rows": int(n_val - len(flow_evals)),
            },
        }
        self.calibration_ = dict(base)
        self.calibration_["tier1_candidates"] = tier1_candidates
        self.calibration_["tier2_candidates"] = tier2_candidates
        self.calibration_["tier1_pareto"] = pareto_rows
        return base

    def predict_cascade(self, feat, expert_id, sticky_weight=None,
                        other_weight=None, threshold=None):
        # Stored calibration defaults: min_pkts_to_eval_ (4 before
        # calibration, 4/5/6 after) on win_pkts (feature 6),
        # tier2_threshold_ (0 before calibration), and the stored
        # MTD consensus weights. Explicit args override. Tier1
        # leaf classes are the calibrated (post-demotion) labels
        # and the tier2 vote is the normalized consensus compared
        # against the (normalized-scale) threshold.
        # Sub-threshold rows return (2, 0, None, 0): not-evaluated pass
        # (class slot 2 is a documented sentinel here, final label 0).
        if sticky_weight is None:
            sticky_weight = int(getattr(self, "sticky_weight_", 30))
        if other_weight is None:
            other_weight = int(getattr(self, "other_weight_", 10))
        if threshold is None:
            threshold = int(getattr(self, "tier2_threshold_", 0))
        if _pkt_count_of(feat) < int(getattr(self, "min_pkts_to_eval_", 4)):
            return (2, 0, None, 0)
        return predict_cascade_nodes(self.tier1_nodes, self.tier2_by_expert,
                                     feat, expert_id, int(sticky_weight),
                                     int(other_weight), int(threshold))
