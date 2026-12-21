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
INGRESS_FEATS = list(range(28))  # every ingress-available feature
VIEWS = {
    # Symmetric C-I-A partition: each expert sees Availability,
    # Confidentiality AND Integrity signal (strictly disjoint 10+10+10).
    0: [0, 2, 4, 15, 18, 19, 21, 23, 25, 28],
    1: [1, 3, 5, 6, 8, 10, 13, 22, 24, 26],
    2: [7, 9, 11, 12, 14, 16, 17, 20, 27, 29],
}
MTD_WEIGHTS = [24, 13, 13]
MTD_WEIGHTS_30 = [30, 10, 10]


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


def tier05_model(Xtr, p_tr, Xcal, ycal, n_trees=8, depth=3, stage_tr=None,
                 fam_tr=None, w_tr=None, stage_cal=None):
    """Stage-1/2-exact, family-balanced, quantile-calibrated Tier-0.5."""
    mask = np.ones(len(p_tr), dtype=bool)
    fallback = False
    if stage_tr is not None:
        m = np.isin(stage_tr, (1, 2))
        if m.sum() >= 100:
            mask = m
        else:
            fallback = True
    sw = None
    if w_tr is not None:
        sw = np.asarray(w_tr, dtype=np.float64).copy()
        if fam_tr is not None:
            fams = np.asarray(fam_tr)
            for f in np.unique(fams):
                cnt = max(1, int((fams == f).sum()))
                sw[fams == f] *= 1.0 / cnt
        sw = sw * 4.0 / max(1e-9, sw.mean())  # average weight kept at 4
    X = Xtr[mask][:, TIER05_FEATS]
    m = to_model("tier0_5",
                 fit_logit_gbdt(X, logit(p_tr)[mask], n_trees, depth,
                                sample_weight=None if sw is None else sw[mask]),
                 feats=TIER05_FEATS)
    scores = predict_many(m, Xcal)
    cmask = np.ones(len(ycal), dtype=bool)
    if stage_cal is not None:
        cmask = np.isin(stage_cal, (1, 2))
    ben = np.sort(scores[cmask & (ycal == 0)])
    cal_fallback = False
    if len(ben) < 20:
        cal_fallback = True
        ben = np.sort(scores[ycal == 0])
    if len(ben):
        # tie-safe FPR calibration at a 1.5% benign target (unfiltered MAWI
        # carries ~1-2% real background scanners)
        k = int(len(ben) * 0.015)
        m.threshold = int(ben[max(0, len(ben) - 1 - k)])
    else:
        m.threshold, cal_fallback = 0, True
    m.views = {"stage_filter_fallback": fallback,
               "cal_fallback_used": cal_fallback,
               "n_cal_benign": int(len(ben)),
               "threshold": m.threshold}
    return m


def wilson_upper(k, n, z=1.96):
    """One-sided 95% Wilson upper confidence bound on a rate."""
    if n <= 0:
        return 1.0
    ph = k / n
    den = 1.0 + z * z / n
    centre = ph + z * z / (2 * n)
    half = z * ((ph * (1 - ph) / n + z * z / (4 * n * n)) ** 0.5)
    return min(1.0, (centre + half) / den)


MUTABLE_FEATS = [0, 1, 4, 8, 11, 7, 18, 19, 20]


def _perturb_row(x, eps_frac, rng):
    xp = np.array(x, dtype=np.int64, copy=True)
    for f in MUTABLE_FEATS:
        span = max(1, int(abs(xp[f]) * eps_frac))
        xp[f] = max(0, xp[f] + rng.randint(-span, span))
    if xp[2] > xp[3]:
        xp[3] = xp[2]
    return xp


def _tier1_eval(dt, X, y, Xcal, ycal, eps_frac, seed, ycal_fam=None):
    """Prior-invariant Tier-1 admission.

    cal attack escape is budgeted globally (<= 1.5% overall, <= 2.5% per
    C-I-A family, <= 2.0% under eps=0.05 perturbation) instead of
    requiring a raw per-leaf posterior, which is impossible under an
    attack-dominated calibration prior.
    """
    leaf = dt.apply(X).astype(int)
    have_cal = Xcal is not None and len(Xcal)
    leaf_cal = dt.apply(Xcal).astype(int) if have_cal else np.array([])
    pert_leaf = np.array([])
    if have_cal:
        rng = np.random.RandomState(seed)
        pert_leaf = np.array([
            dt.apply(_perturb_row(x, eps_frac, rng).reshape(1, -1))[0]
            for x in Xcal])
    fam_cal = np.asarray(ycal_fam) if (ycal_fam is not None and have_cal) \
        else None
    n_ben_cal = int((ycal == 0).sum()) if have_cal else 0
    n_atk_cal = int((ycal == 1).sum()) if have_cal else 0
    fam_atk_tot = {}
    if fam_cal is not None:
        for f in np.unique(fam_cal):
            fam_atk_tot[int(f)] = int(
                ((fam_cal == f) & (ycal == 1)).sum())
    min_ben = max(25, int(0.002 * n_ben_cal))
    stats, classes, cand = {}, {}, []
    for lf in np.unique(leaf):
        mask = leaf == lf
        n = int(mask.sum())
        na = int((y[mask] == 1).sum())
        nb = n - na
        n_p = int((pert_leaf == lf).sum()) if len(pert_leaf) else 0
        na_p = (int(((pert_leaf == lf) & (ycal == 1)).sum())
                if len(pert_leaf) else 0)
        p_rate = (na_p / n_p) if n_p else 0.0
        if have_cal:
            cm = leaf_cal == lf
            n_ben_l = int((cm & (ycal == 0)).sum())
            n_atk_l = int((cm & (ycal == 1)).sum())
        else:
            n_ben_l, n_atk_l = nb, na
        ben_share = n_ben_l / max(1, n_ben_cal)
        atk_esc = n_atk_l / max(1, n_atk_cal)
        stats[int(lf)] = {
            "n_leaf_train": n, "n_benign_cal": n_ben_l,
            "n_attack_cal": n_atk_l,
            "ben_share": round(ben_share, 6),
            "atk_escape": round(atk_esc, 6),
            "balanced_prior_attack": round(
                atk_esc / max(ben_share + atk_esc, 1e-9), 6),
            "eps_perturbed_attack_rate": round(p_rate, 6)}
        if wilson_upper(nb, n) <= 0.005:
            classes[int(lf)] = "CLEAR_ATTACK"
        else:
            classes[int(lf)] = "ESCALATE"
            if (n_ben_l >= min_ben
                    and atk_esc / max(ben_share + atk_esc, 1e-9) <= 0.08
                    and p_rate <= 0.020):
                cand.append((atk_esc / max(ben_share, 1e-9), -n_ben_l,
                             int(lf)))
    cand.sort()
    admitted = []
    for _, _, lf in cand:
        new_adm = admitted + [lf]
        k_sum = sum(stats[x]["n_attack_cal"] for x in new_adm)
        ok = n_atk_cal == 0 or k_sum / n_atk_cal <= 0.015
        if ok and fam_cal is not None:
            for f, tot in fam_atk_tot.items():
                if tot < 50:
                    continue
                cf = sum(int(((leaf_cal == x) & (fam_cal == f)
                              & (ycal == 1)).sum()) for x in new_adm)
                if cf / tot > 0.025:
                    ok = False
                    break
        if ok and n_atk_cal:
            kp = sum(int(((pert_leaf == x) & (ycal == 1)).sum())
                     for x in new_adm)
            if kp / n_atk_cal > 0.020:
                ok = False
        if ok:
            admitted = new_adm
    for lf in admitted:
        classes[lf] = "CLEAR_BENIGN"
    if have_cal:
        adm = np.isin(leaf_cal, admitted)
        ben_m = ycal == 0
        atk_m = ycal == 1
        offload = float(adm[ben_m].mean()) if ben_m.any() else 0.0
        escape = float(adm[atk_m].mean()) if atk_m.any() else 0.0
        ca = np.array([classes.get(int(l)) == "CLEAR_ATTACK"
                       for l in leaf_cal[ben_m]]) if ben_m.any() else np.array([])
        ca_fpr = float(ca.mean()) if len(ca) else 0.0
    else:
        ben_rows = leaf[y == 0]
        atk_rows = leaf[y == 1]
        offload = float(np.mean([classes[int(l)] == "CLEAR_BENIGN"
                                 for l in ben_rows])) if len(ben_rows) else 0.0
        escape = float(np.mean([classes[int(l)] == "CLEAR_BENIGN"
                                for l in atk_rows])) if len(atk_rows) else 0.0
        ca_fpr = float(np.mean([classes[int(l)] == "CLEAR_ATTACK"
                                for l in ben_rows])) if len(ben_rows) else 0.0
    return {"offload": offload, "escape": escape, "ca_fpr": ca_fpr,
            "n_clear_benign": len(admitted),
            "min_support": min_ben,
            "leaf_class": classes, "leaf_stats": stats}


def tier1_model(Xtr, p_tr, ytr, Xcal=None, ycal=None, eps_frac=0.05,
                min_benign_leaves=4, seed=0, stage_tr=None, stage_cal=None,
                fam_cal=None, sweep=True):
    """Depth-4 safety-demoted Tier-1; sweeps attack-weight x min-leaf.

    Selects the candidate maximizing eps=0.05 offload subject to
    attack_escape <= 1.5% and clear-attack FPR <= 0.5%.
    """
    mask = np.ones(len(p_tr), dtype=bool)
    if stage_tr is not None:
        m34 = np.isin(stage_tr, (3, 4))
        if m34.sum() >= 100:
            mask = m34
    X = Xtr[mask][:, INGRESS_FEATS]
    z = logit(p_tr)[mask]
    y = ytr[mask]
    Xc, yc, fc = Xcal, ycal, fam_cal
    if stage_cal is not None and ycal is not None:
        m34c = np.isin(stage_cal, (3, 4))
        if m34c.sum() >= 20:
            Xc, yc = Xcal[m34c], ycal[m34c]
            fc = fam_cal[m34c] if fam_cal is not None else None
    if Xc is not None:
        Xc = Xc[:, INGRESS_FEATS]
    combos = ([(aw, msl) for aw in (0.5, 1.0, 2.0, 4.0)
               for msl in (25, 100, 300)] if sweep else [(1.0, 25)])
    best = None
    for aw, msl in combos:
        dt = DecisionTreeRegressor(max_depth=5, min_samples_leaf=msl,
                                   random_state=seed)
        dt.fit(X, z, sample_weight=1.0 + aw * y)
        ev = _tier1_eval(dt, X, y, Xc, yc, eps_frac, seed, ycal_fam=fc)
        ok = ev["escape"] <= 0.015 and ev["ca_fpr"] <= 0.005
        rank = (1 if ok else 0, ev["offload"], ev["n_clear_benign"])
        if best is None or rank > best[0]:
            best = (rank, dt, msl, aw, ev)
    _, dt, msl, aw, ev = best
    m = to_model("tier1", [dt], feats=INGRESS_FEATS)
    m.views = {"leaf_class": ev["leaf_class"], "leaf_stats": ev["leaf_stats"],
               "min_samples_leaf": msl, "attack_weight": aw,
               "eps_frac": eps_frac,
               "offload_benign": round(ev["offload"], 4),
               "attack_escape": round(ev["escape"], 4),
               "clear_attack_benign_fpr": round(ev["ca_fpr"], 4),
               "n_clear_benign_leaves": ev["n_clear_benign"],
               "sweep_ok": bool(best[0][0])}
    return m


def candidate_a(Xtr, p_tr, weights=None):
    z = logit(p_tr)
    experts = []
    for vid, feats in VIEWS.items():
        dts = fit_logit_gbdt(Xtr[:, feats], z, 6, 4, seed=vid)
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

    def _transform(self, X):
        from control_plane.v2.distill.export import ilog2_q4

        L = np.vectorize(ilog2_q4)(np.maximum(np.asarray(X), 0))
        return (L - self._mean_q4) / self._std_q4

    def fit(self, X, z, sample_weight=None):
        from control_plane.v2.distill.export import ilog2_q4

        X = np.asarray(X, dtype=np.float64)
        L = np.vectorize(ilog2_q4)(np.maximum(X, 0))
        self._mean_q4 = L.mean(axis=0)
        # std floor 4.0 keeps inv_std_q8 = 256/std <= 64 (no int8 saturation)
        self._std_q4 = np.maximum(L.std(axis=0), 4.0)
        Xn = (L - self._mean_q4) / self._std_q4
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
                self.params[i][0] = np.clip(
                    self.params[i][0] - self.lr * np.clip(gw, -1, 1), -5, 5)
                self.params[i][1] = np.clip(
                    self.params[i][1] - self.lr * np.clip(gb, -1, 1), -5, 5)
                if i > 0:
                    d = d_pre @ w.T
        return self

    def predict(self, X):
        return self._forward(self._transform(X))[-1][:, 0]

    def quantize(self):
        """Fixed-point int8 export with exact shared input normalization."""
        layers = []
        act_scale = np.full(len(self._mean_q4), 1.0)
        for i, (w, b) in enumerate(self.params):
            w = np.nan_to_num(w, nan=0.0, posinf=5.0, neginf=-5.0)
            b = np.nan_to_num(b, nan=0.0, posinf=5.0, neginf=-5.0)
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
        mean_q4 = [int(round(v)) for v in self._mean_q4]
        inv_std_q8 = [int(round(256.0 / v)) for v in self._std_q4]
        return MLPModel("tinymlp_int8", layers, mean_q4=mean_q4,
                        inv_std_q8=inv_std_q8)

    def predict_int(self, X):
        m = self.quantize()
        return np.array([m.predict_int(row) for row in X], dtype=np.int64)
