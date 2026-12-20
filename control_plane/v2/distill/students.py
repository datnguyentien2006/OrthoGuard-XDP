#!/usr/bin/env python3
"""Distilled XDP-native student models (integer-only inference).

Every student is trained on Teacher soft targets (logit distillation)
and quantized to int32 thresholds / int16 leaf scores (x1024) or int8
MLP weights. All inference is integer; export via distill/export.py.
"""
import sys
from pathlib import Path

import numpy as np
from sklearn.tree import DecisionTreeRegressor

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2.distill.export import (  # noqa: E402
    GBDTModel, MLPModel, clamp_i16)

TIER05_FEATS = list(range(18, 28))
INGRESS_FEATS = list(range(0, 15)) + list(range(18, 28))
VIEWS = {
    0: [0, 1, 2, 3, 4, 5, 18, 19, 20, 21],
    1: [6, 7, 8, 9, 10, 11, 12, 22, 25, 26],
    2: [13, 14, 15, 16, 17, 23, 24, 27, 28, 29],
}
MTD_WEIGHTS = [30, 10, 10]


def logit(p, eps=1e-6):
    p = np.clip(np.asarray(p, dtype=np.float64), eps, 1 - eps)
    return np.log(p / (1 - p))


def fit_logit_gbdt(X, z, n_trees, depth, seed=0, sample_weight=None):
    F = np.full(len(z), float(np.mean(z)))
    trees = []
    for _ in range(n_trees):
        resid = z - F
        dt = DecisionTreeRegressor(max_depth=depth, random_state=seed)
        dt.fit(X, resid, sample_weight=sample_weight)
        trees.append(dt)
        F = F + dt.predict(X)
    return trees


def quantize_tree(dt, feats=None):
    t = dt.tree_
    nodes = []
    for i in range(t.node_count):
        if t.children_left[i] == -1:
            nodes.append({"feature": -1, "threshold": 0, "left": -1,
                          "right": -1,
                          "leaf_score": clamp_i16(
                              round(float(t.value[i][0][0]) * 1024))})
        else:
            f = int(t.feature[i])
            if feats is not None:
                f = int(feats[f])  # slice index -> absolute ABI feature
            nodes.append({"feature": f,
                          "threshold": int(round(float(t.threshold[i]))),
                          "left": int(t.children_left[i]),
                          "right": int(t.children_right[i]),
                          "leaf_score": 0})
    return nodes


def to_model(name, dts, feats=None, **kw):
    return GBDTModel(name, [quantize_tree(d, feats) for d in dts], **kw)


def predict_many(model, X):
    return np.array([model.predict_int(row) for row in X], dtype=np.int64)


def tier05_model(Xtr, p_tr, Xcal, ycal, n_trees=4, depth=3):
    X = Xtr[:, TIER05_FEATS]
    m = to_model("tier0_5", fit_logit_gbdt(X, logit(p_tr), n_trees, depth),
                 feats=TIER05_FEATS)
    scores = predict_many(m, Xcal)
    ben = np.sort(scores[ycal == 0])
    if len(ben):
        # tie-safe FPR calibration: at most floor(n * 0.5%) benign rows
        # strictly above the threshold.
        k = int(len(ben) * 0.005)
        m.threshold = int(ben[max(0, len(ben) - 1 - k)])
    else:
        m.threshold = 0
    return m


def tier1_model(Xtr, p_tr, ytr, eps_frac=0.05, min_benign_leaves=4):
    X = Xtr[:, INGRESS_FEATS]
    dt = fit_logit_gbdt(X, logit(p_tr), 1, 4)[0]
    m = to_model("tier1", [dt], feats=INGRESS_FEATS)
    leaf = dt.apply(X).astype(int)
    stats = {}
    for lf in np.unique(leaf):
        mask = leaf == lf
        stats[int(lf)] = (int(mask.sum()), int((ytr[mask] == 1).sum()))
    tau = 0.01
    classes = {}
    while True:
        classes = {}
        for lf, (n, na) in stats.items():
            p_rob = (na + eps_frac * n) / (n * (1 + eps_frac)) if n else 0.5
            classes[lf] = ("CLEAR_BENIGN" if p_rob <= tau else
                           "CLEAR_ATTACK" if p_rob >= 0.9 else "ESCALATE")
        if sum(1 for c in classes.values() if c == "CLEAR_BENIGN") \
                >= min_benign_leaves or tau >= 0.25:
            break
        tau += 0.01
    forced = []
    n_cb = sum(1 for c in classes.values() if c == "CLEAR_BENIGN")
    if n_cb < min_benign_leaves:
        # Pareto demotion: guarantee >= 4 clear-benign leaves by demoting
        # the lowest attack-purity leaves first.
        def p_rob(item):
            n, na = item[1]
            return (na + eps_frac * n) / (n * (1 + eps_frac)) if n else 1.0

        for lf, _ in sorted(stats.items(), key=p_rob):
            if classes[lf] != "CLEAR_BENIGN":
                classes[lf] = "CLEAR_BENIGN"
                forced.append(lf)
                n_cb += 1
            if n_cb >= min_benign_leaves:
                break
    m.views = {"leaf_class": classes, "tau_benign": round(tau, 4),
               "eps_frac": eps_frac, "forced_demotions": forced}
    ben_rows = leaf[ytr == 0]
    atk_rows = leaf[ytr == 1]
    offload = np.mean([classes[int(l)] == "CLEAR_BENIGN" for l in ben_rows]) \
        if len(ben_rows) else 0.0
    escape = np.mean([classes[int(l)] == "CLEAR_BENIGN" for l in atk_rows]) \
        if len(atk_rows) else 0.0
    m.views.update({"offload_benign": round(float(offload), 4),
                    "attack_escape": round(float(escape), 4),
                    "n_clear_benign_leaves": sum(
                        1 for c in classes.values() if c == "CLEAR_BENIGN")})
    return m


def candidate_a(Xtr, p_tr, weights=None):
    z = logit(p_tr)
    experts = []
    for vid, feats in VIEWS.items():
        dts = fit_logit_gbdt(Xtr[:, feats], z, 4, 4, seed=vid)
        experts.append(to_model("expert_%d" % vid, dts, feats=feats))
    return experts, (weights or MTD_WEIGHTS)


def combine_experts(experts, weights, X):
    scores = np.zeros(len(X), dtype=np.int64)
    for e, w in zip(experts, weights):
        scores += w * predict_many(e, X)
    return scores // sum(weights)


def vanilla_model(Xtr, p_tr, depth=6):
    return to_model("vanilla", fit_logit_gbdt(Xtr, logit(p_tr), 1, depth))


def advtrain_model(Xtr, p_tr, augment_fn, depth=6):
    Xa = augment_fn(Xtr)
    za = logit(p_tr)
    X2 = np.vstack([Xtr, Xa])
    z2 = np.concatenate([za, za])
    return to_model("advtrain", fit_logit_gbdt(X2, z2, 1, depth))


def static_gbdt(Xtr, p_tr, n_trees=12, depth=4):
    return to_model("static_gbdt",
                    fit_logit_gbdt(Xtr, logit(p_tr), n_trees, depth))


class TinyMLP:
    """30->16->8->1 MLP; trains in float, exports int8 fixed-point."""

    def __init__(self, hidden=(16, 8), seed=0, lr=0.02, epochs=120):
        self.hidden = hidden
        self.seed = seed
        self.lr = lr
        self.epochs = epochs
        self.params = None
        self.xmax = None

    def _init(self, n_in):
        rng = np.random.RandomState(self.seed)
        dims = [n_in] + list(self.hidden) + [1]
        self.params = []
        for i in range(len(dims) - 1):
            w = rng.randn(dims[i], dims[i + 1]) * np.sqrt(2.0 / dims[i])
            b = np.zeros(dims[i + 1])
            self.params.append([w, b])
        return dims

    def _forward(self, X):
        acts = [X]
        h = X
        for i, (w, b) in enumerate(self.params):
            h = h @ w + b
            if i != len(self.params) - 1:
                h = np.maximum(h, 0)
            acts.append(h)
        return acts

    def fit(self, X, z, sample_weight=None):
        X = np.asarray(X, dtype=np.float64)
        self.xmax = np.maximum(X.max(axis=0), 1)
        Xn = X / self.xmax
        z = np.asarray(z, dtype=np.float64)
        self._init(X.shape[1])
        n = len(X)
        for _ in range(self.epochs):
            acts = self._forward(Xn)
            d = ((acts[-1][:, 0] - z) / n)[:, None]
            for i in reversed(range(len(self.params))):
                w, b = self.params[i]
                d_pre = d if i == len(self.params) - 1 \
                    else d * (acts[i + 1] > 0)
                gw = acts[i].T @ d_pre
                gb = d_pre.sum(axis=0)
                self.params[i][0] -= self.lr * gw
                self.params[i][1] -= self.lr * gb
                if i > 0:
                    d = d_pre @ w.T
        return self

    def predict(self, X):
        return self._forward(np.asarray(X) / self.xmax)[-1][:, 0]

    def quantize(self):
        """Fixed-point int8 export with exact shared input normalization."""
        layers = []
        act_scale = self.xmax / 127.0
        for i, (w, b) in enumerate(self.params):
            s_in = float(np.mean(act_scale))
            s_w = float(np.max(np.abs(w))) / 127.0 or 1e-9
            wq = np.clip(np.round(w / s_w), -127, 127).astype(int)
            y_scale = 1.0 if i == len(self.params) - 1 else s_w * 127.0
            shift = int(round(np.log2(max(1e-9, y_scale / (s_w * s_in)))))
            shift = max(0, min(30, shift))
            bq = np.round(b / (s_w * s_in)).astype(int)
            layers.append({"in": w.shape[0], "out": w.shape[1],
                           "shift": shift, "weights": wq.T.tolist(),
                           "bias": bq.tolist()})
            act_scale = np.full(w.shape[1], s_w * s_in * (2 ** shift))
        return MLPModel("tinymlp_int8", layers,
                        xmax=[int(np.ceil(v)) for v in self.xmax])

    def predict_int(self, X):
        m = self.quantize()
        return np.array([m.predict_int(row) for row in X], dtype=np.int64)
