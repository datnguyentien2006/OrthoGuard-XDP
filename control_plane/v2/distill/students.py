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
TARGET_FPR = 0.015
# Benign og_modern_cia hard negatives (chunked upload, CDN DNS, keepalive,
# compound) are upweighted in every trainable student. The mask is built by
# evaluator.run from the train_pool cohort only; heldout_eval rows are never
# in it, so the upweight cannot leak into the report-only holdout.
MODERN_HN_UPWEIGHT = 1.5
# Modern-cohort weighting: og_modern_cia train_pool rows (benign hard
# negatives AND C-I-A attacks) are raised to a target effective share of the
# gradient, normalized per scenario so a chatty scenario cannot dominate.
# 0.10 sits inside the documented 8-12% band; on the shipped corpus that is
# a ~20-40x per-row boost.
MODERN_COHORT_SHARE = 0.10
MODERN_COHORT_SHARE_RANGE = (0.08, 0.12)


def configure_modern_cohort(share):
    """Set the target modern-cohort share (clamped to the documented band)."""
    global MODERN_COHORT_SHARE
    lo, hi = MODERN_COHORT_SHARE_RANGE
    MODERN_COHORT_SHARE = float(min(max(float(share), lo), hi))
    return MODERN_COHORT_SHARE


def modern_cohort_weights(is_modern, scenario_code, base=None,
                          target_share=None):
    """Per-row weights giving the modern cohort a target gradient share.

    ``is_modern`` must select og_modern_cia train_pool rows only (split
    0/1): heldout_eval routing is the caller's responsibility and must
    never be in it. ``scenario_code`` is a compact per-row scenario id
    (e.g. the loader's subtype code): every scenario receives the SAME
    total weight whatever its row count, so the per-row boost is about
    ``target_share * n_rest / (n_scenarios * rows_in_scenario)`` - roughly
    20-40x for the shipped corpus. ``base`` is the already-balanced weight
    vector the cohort is mixed into (ones by default); the returned vector
    puts exactly ``target_share`` of the total weight on the modern rows.

    The result can be passed as ``modern_weight`` to the GBDT students or
    multiplied into ``TinyMLP.fit(sample_weight=...)``.
    """
    is_modern = np.asarray(is_modern, dtype=bool)
    if target_share is None:
        target_share = MODERN_COHORT_SHARE
    lo, hi = MODERN_COHORT_SHARE_RANGE
    target_share = float(min(max(float(target_share), lo), hi))
    w = (np.ones(len(is_modern), dtype=np.float64) if base is None
         else np.asarray(base, dtype=np.float64).copy())
    if not is_modern.any():
        return w
    rest = float(w[~is_modern].sum())
    if rest <= 0 or target_share >= 1.0:
        return w
    scen = (np.zeros(len(is_modern), dtype=np.int64)
            if scenario_code is None else np.asarray(scenario_code))
    groups = {}
    for i in np.flatnonzero(is_modern):
        groups.setdefault(int(scen[i]), []).append(int(i))
    modern_total = target_share * rest / (1.0 - target_share)
    per_scen = modern_total / max(1, len(groups))
    for idx in groups.values():
        idx = np.asarray(idx, dtype=np.int64)
        have = float(w[idx].sum())
        if have <= 0:
            w[idx] = per_scen / max(1, len(idx))
        else:
            w[idx] *= per_scen / have
    return w


# Problem-space mutable ingress features (shared with eval_blocks EoT).
PS_MUTABLE = [0, 1, 4, 8, 11, 7, 18, 19, 20]
PS_BUDGETS = {2: (0.15, 2), 4: (0.35, 6)}


def constrain_features(xp):
    """Physical constraints: min <= ewma <= max, span = max-min."""
    xp = np.asarray(xp, dtype=np.int64).copy()
    xp[1] = min(max(xp[1], xp[2]), xp[3])
    xp[4] = max(0, xp[3] - xp[2])
    return xp


def problem_space_perturb(x, eps_frac, chaff, rng):
    """Bounded functional perturbation (same operator for AdvTrain and EoT)."""
    xp = np.asarray(x, dtype=np.int64).copy()
    for f in PS_MUTABLE:
        span = max(1, int(abs(xp[f]) * eps_frac))
        xp[f] = max(0, xp[f] + rng.randint(-span, span))
    for f in (5, 6, 12):
        xp[f] += rng.randint(0, chaff + 1)
    return constrain_features(xp)


def smooth_quantile(ben_scores, q):
    """Smooth linear-interpolated ``q`` quantile of a benign score array.

    The order statistic is linearly interpolated at position
    ``q * (n - 1)`` between its neighbouring sorted scores, with NO
    tie-block snap / tie-safe index fallback: when both neighbours lie
    inside one tie block the result is that block's value, and when they
    straddle a block the result can land in the gap below it, so the
    realized benign FPR at the result may exceed ``1 - q``. Integer grids
    floor the interpolated value onto the integer grid; float grids
    preserve the interpolated value unchanged.

    This helper is used ONLY for the modern guard floor on the Tier-0.5
    head (see scripts/v2_rescore_frozen_phase2.calibrate_guarded with
    ``guard_rule="min_smooth"``). Clean components and the Tier-2 heads
    use the tie-safe calibrate_tau below, never this helper.
    """
    ben = np.sort(np.asarray(ben_scores))
    if not len(ben):
        return None
    is_float = bool(np.issubdtype(ben.dtype, np.floating))
    n = len(ben)
    pos = float(np.clip(float(q) * (n - 1), 0.0, n - 1))
    lo = int(np.floor(pos))
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    val = float(ben[lo]) * (1.0 - frac) + float(ben[hi]) * frac \
        if hi != lo else float(ben[lo])
    if is_float:
        return val
    return int(np.floor(val))


def calibrate_tau(scores, benign_mask, target_fpr=TARGET_FPR):
    """Tie-safe (1 - target_fpr) quantile threshold on benign scores.

    Interpolated (1 - target_fpr) quantile with a tie-safe index fallback
    when the realized benign FPR would exceed the target, so the realized
    FPR never exceeds it. Integer grids floor the interpolated quantile
    onto the integer grid (and ceil the fallback index value); float
    grids preserve the interpolated value (and the raw fallback value).
    Pre-Phase-4B-3 semantics, restored after the smooth variant left
    tau_05 pinned at a tie-block top (2384, both quantile neighbours
    inside the block) and broke tau_2_gbdt to 40 at a realized clean FPR
    of 1.71% on the sparse n=117 clean stage-3/4 cohort.
    """
    ben = np.sort(np.asarray(scores)[np.asarray(benign_mask, dtype=bool)])
    if not len(ben):
        return 0, None
    is_float = bool(np.issubdtype(ben.dtype, np.floating))
    q = float(np.quantile(ben, 1.0 - target_fpr))
    if is_float:
        # keep the score's own grid: a float threshold is compared directly
        # against float scores, never rounded onto the integer grid
        thr = q
    else:
        # strict-alarm rule is score > thr, so floor the interpolated
        # quantile onto the integer grid
        thr = int(np.floor(q))
    if float(np.mean(ben > thr)) > target_fpr:
        # tie block would overspend the FPR budget: step to the safe index
        # (k = floor(n * target), so k/n can never exceed the target)
        k = int(len(ben) * target_fpr)
        idx = max(0, len(ben) - 1 - k)
        if is_float:
            thr = float(ben[idx])
        else:
            # ceil, not truncation: rounding a fractional score down onto
            # the integer grid would admit its whole tie block
            thr = int(np.ceil(ben[idx]))
    return thr, round(float(np.mean(ben > thr)), 6)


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
            # sklearn routes x <= t_float; for integer features that is
            # exactly x <= floor(t_float), so the exported integer threshold
            # must floor - int(round()) would admit one extra value.
            nodes.append({"feature": f,
                          "threshold": int(np.floor(float(t.threshold[i]))),
                          "left": int(t.children_left[i]),
                          "right": int(t.children_right[i]),
                          "leaf_score": 0})
    return nodes


def to_model(name, dts, feats=None, **kw):
    return GBDTModel(name, [quantize_tree(d, feats) for d in dts], **kw)


def predict_many(model, X):
    return np.array([model.predict_int(row) for row in X], dtype=np.int64)


def tier05_model(Xtr, p_tr, Xcal, ycal, n_trees=8, depth=3, stage_tr=None,
                 fam_tr=None, w_tr=None, stage_cal=None, ybin_tr=None,
                 target_fpr=TARGET_FPR, hard_neg_mask=None, hard_neg_cal=None,
                 hard_neg_weight=MODERN_HN_UPWEIGHT, modern_mask=None,
                 modern_scenario=None, modern_share=None, modern_cal=None):
    """Stage-1/2-exact, balanced, quantile-calibrated Tier-0.5.

    Weights are inverse-frequency balanced on (y_bin, y_family); the
    threshold is the tie-safe (1 - target_fpr) benign quantile (see
    calibrate_tau: interpolated quantile plus tie-safe index fallback, so
    the realized cal FPR never exceeds the target).
    ``hard_neg_mask`` (train rows) force-includes and upweights the benign
    og_modern_cia hard negatives (``hard_neg_cal`` widens the stage filter
    for their cal rows). ``modern_mask``/``modern_scenario`` raise the
    whole modern train_pool cohort (benign AND attacks) to ``modern_share``
    of the gradient via modern_cohort_weights; ``modern_cal`` removes the
    modern cohort from the tau set - including the <20-row fallback - so
    tau comes from clean public cal quantiles (a modern cohort must never
    yank tau_05). All masks are the caller's: heldout_eval must never be
    in them.
    """
    hn = (np.zeros(len(p_tr), dtype=bool) if hard_neg_mask is None
          else np.asarray(hard_neg_mask, dtype=bool))
    mod = (np.zeros(len(p_tr), dtype=bool) if modern_mask is None
           else np.asarray(modern_mask, dtype=bool))
    mask = np.ones(len(p_tr), dtype=bool)
    fallback = False
    if stage_tr is not None:
        m = np.isin(stage_tr, (1, 2)) | hn | mod
        if m.sum() >= 100:
            mask = m
        else:
            fallback = True
    sw = None
    if w_tr is not None or hn.any() or mod.any():
        sw = (np.ones(len(p_tr), dtype=np.float64) if w_tr is None
              else np.asarray(w_tr, dtype=np.float64).copy())
        if fam_tr is not None:
            fams = np.asarray(fam_tr)
            for f in np.unique(fams):
                cnt = max(1, int((fams == f).sum()))
                sw[fams == f] *= 1.0 / cnt
        if ybin_tr is not None:
            ybs = np.asarray(ybin_tr)
            for v in np.unique(ybs):
                cnt = max(1, int((ybs == v).sum()))
                sw[ybs == v] *= 1.0 / cnt
        sw[hn] *= float(hard_neg_weight)
        if mod.any():
            # target the share inside the rows actually fitted, not the
            # full corpus (the stage filter would otherwise inflate it)
            scen = (None if modern_scenario is None
                    else np.asarray(modern_scenario)[mask])
            sw = np.asarray(sw, dtype=np.float64).copy()
            sw[mask] = modern_cohort_weights(mod[mask], scen, base=sw[mask],
                                             target_share=modern_share)
        sw = sw * 4.0 / max(1e-9, sw.mean())  # average weight kept at 4
    X = Xtr[mask][:, TIER05_FEATS]
    m = to_model("tier0_5",
                 fit_logit_gbdt(X, logit(p_tr)[mask], n_trees, depth,
                                sample_weight=None if sw is None else sw[mask]),
                 feats=TIER05_FEATS)
    scores = predict_many(m, Xcal)
    hn_cal = (np.zeros(len(ycal), dtype=bool) if hard_neg_cal is None
              else np.asarray(hard_neg_cal, dtype=bool))
    mod_cal = (np.zeros(len(ycal), dtype=bool) if modern_cal is None
               else np.asarray(modern_cal, dtype=bool))
    cmask = np.ones(len(ycal), dtype=bool)
    if stage_cal is not None:
        cmask = np.isin(stage_cal, (1, 2)) | hn_cal
    # Clean public quantiles: the modern cohort never sets tau. Applied
    # unconditionally - mod_cal is all-False when no cohort mask is given.
    cmask = cmask & ~mod_cal
    ben_mask = cmask & (ycal == 0)
    excluded_from_tau = 0
    if stage_cal is not None and modern_cal is not None:
        excluded_from_tau = int((
            (ycal == 0) & (np.isin(stage_cal, (1, 2)) | hn_cal)
            & mod_cal).sum())
    cal_fallback = False
    if int(ben_mask.sum()) < 20:
        cal_fallback = True
        ben_mask = (ycal == 0) & ~mod_cal
    m.threshold, cal_fpr = calibrate_tau(scores, ben_mask, target_fpr)
    if cal_fpr is None:
        m.threshold, cal_fallback = 0, True
    m.views = {"stage_filter_fallback": fallback,
               "cal_fallback_used": cal_fallback,
               "n_cal_benign": int(ben_mask.sum()),
               "threshold": m.threshold,
               "tau_05": m.threshold,
               "target_fpr": target_fpr,
               "cal_percentile": round(100.0 * (1.0 - target_fpr), 1),
               "cal_fpr_at_tau": cal_fpr,
               "balanced_on": ["y_bin", "y_family"],
               "hard_neg_upweight": {
                   "weight": float(hard_neg_weight),
                   "n_train_rows": int(hn.sum()),
                   # cal hard negatives that actually reach the tau set:
                   # the modern cohort is excluded from tau (clean public cal)
                   "n_cal_hard_neg_rows": int(
                       (hn_cal & (ycal == 0) & ~mod_cal).sum())},
               "modern_cohort_upweight": {
                   "target_share": (float(modern_share)
                                    if modern_share is not None
                                    else float(MODERN_COHORT_SHARE)),
                   "achieved_share": (
                       round(float(sw[mask][mod[mask]].sum()
                                   / sw[mask].sum()), 4)
                       if (mod.any() and sw is not None) else None),
                   "n_train_rows": int(mod.sum()),
                   "n_scenarios": (
                       int(len(np.unique(np.asarray(modern_scenario)[mod])))
                       if (mod.any() and modern_scenario is not None)
                       else None),
                   "tau_cohort": ("clean_public_excluding_modern"
                                  if modern_cal is not None
                                  else "all_cal_benign"),
                   "n_cal_benign_rows_excluded_from_tau": excluded_from_tau}}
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


def _tier1_eval(dt, X, y, Xcal, ycal, eps_frac, seed, ycal_fam=None,
                modern_cal_benign=None, extra_clean_benign_X=None):
    """Prior-invariant Tier-1 admission.

    cal attack escape is budgeted globally (<= 1.5% overall, <= 2.5% per
    C-I-A family, <= 2.0% under eps=0.05 perturbation) instead of
    requiring a raw per-leaf posterior, which is impossible under an
    attack-dominated calibration prior.

    A leaf may be CLEAR_ATTACK only when it has ZERO benign collisions in
    BOTH the clean public cal benign cohort AND the modern cal benign
    cohort. ``modern_cal_benign`` is an optional boolean mask over the cal
    rows (intersected with ``ycal == 0``; default None keeps the
    pre-existing clean-only behaviour). ``extra_clean_benign_X`` is an
    optional feature matrix of additional clean-public benign rows (e.g.
    stage-1/2 snapshots excluded from the stage-3/4 admission cohort) that
    count as collision evidence only: they do not enter offload, escape or
    the perturbation budget. Any CLEAR_ATTACK leaf that collides with
    either benign cohort is demoted to ESCALATE (code 0), so those flows
    escalate to Tier-2 instead of being dropped.
    """
    leaf = dt.apply(X).astype(int)
    have_cal = Xcal is not None and len(Xcal)
    leaf_cal = dt.apply(Xcal).astype(int) if have_cal else np.array([])
    extra_leaf = (dt.apply(np.asarray(extra_clean_benign_X)).astype(int)
                  if extra_clean_benign_X is not None
                  and len(extra_clean_benign_X) else np.array([], dtype=int))
    n_extra_ben = len(extra_leaf)
    pert_leaf = np.array([])
    if have_cal:
        rng = np.random.RandomState(seed)
        pert_leaf = np.array([
            dt.apply(_perturb_row(x, eps_frac, rng).reshape(1, -1))[0]
            for x in Xcal])
    fam_cal = np.asarray(ycal_fam) if (ycal_fam is not None and have_cal) \
        else None
    if have_cal:
        ycal = np.asarray(ycal)
        if modern_cal_benign is None:
            mod_ben_cal = np.zeros(len(ycal), dtype=bool)
        else:
            mbc = np.asarray(modern_cal_benign, dtype=bool)
            if len(mbc) != len(ycal):
                raise ValueError(
                    "modern_cal_benign mask length %d != cal rows %d"
                    % (len(mbc), len(ycal)))
            mod_ben_cal = mbc & (ycal == 0)
        clean_ben_cal = (ycal == 0) & ~mod_ben_cal
    else:
        mod_ben_cal = np.zeros(0, dtype=bool)
        clean_ben_cal = np.zeros(0, dtype=bool)
    n_ben_cal = int(clean_ben_cal.sum()) if have_cal else 0
    n_mod_ben_cal = int(mod_ben_cal.sum()) if have_cal else 0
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
            n_ben_l = int((cm & clean_ben_cal).sum())
            n_mod_ben_l = int((cm & mod_ben_cal).sum())
            n_atk_l = int((cm & (ycal == 1)).sum())
        else:
            n_ben_l, n_atk_l = nb, na
            n_mod_ben_l = 0
        n_extra_ben_l = int((extra_leaf == lf).sum()) if n_extra_ben else 0
        n_clean_coll = n_ben_l + n_extra_ben_l
        ben_share = n_ben_l / max(1, n_ben_cal)
        atk_esc = n_atk_l / max(1, n_atk_cal)
        stats[int(lf)] = {
            "n_leaf_train": n, "n_benign_cal": n_ben_l,
            "n_extra_clean_benign_collision_cal": n_extra_ben_l,
            "n_clean_benign_collision_cal": n_clean_coll,
            "n_modern_benign_cal": n_mod_ben_l,
            "clean_benign_collision": bool(n_clean_coll > 0),
            "modern_benign_collision": bool(n_mod_ben_l > 0),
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
    # Zero-benign-collision rule for CLEAR_ATTACK: check BOTH benign cal
    # cohorts; a single colliding row demotes the leaf to ESCALATE (code 0).
    clear_attack_before = [lf for lf, c in classes.items()
                           if c == "CLEAR_ATTACK"]
    clean_col_leaves = modern_col_leaves = 0
    clean_col_rows = modern_col_rows = 0
    demoted = []
    for lf in clear_attack_before:
        st = stats[lf]
        ncb = int(st.get("n_clean_benign_collision_cal", 0))
        nmb = int(st.get("n_modern_benign_cal", 0))
        if ncb > 0:
            clean_col_leaves += 1
            clean_col_rows += ncb
        if nmb > 0:
            modern_col_leaves += 1
            modern_col_rows += nmb
        if ncb > 0 or nmb > 0:
            classes[lf] = "ESCALATE"
            demoted.append(lf)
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
        ben_m = clean_ben_cal
        atk_m = ycal == 1
        offload = float(adm[ben_m].mean()) if ben_m.any() else 0.0
        escape = float(adm[atk_m].mean()) if atk_m.any() else 0.0
        ca = np.array([classes.get(int(l)) == "CLEAR_ATTACK"
                       for l in leaf_cal[ben_m]]) if ben_m.any() else np.array([])
        ca_fpr = float(ca.mean()) if len(ca) else 0.0
        if mod_ben_cal.any():
            mca = np.array([classes.get(int(l)) == "CLEAR_ATTACK"
                            for l in leaf_cal[mod_ben_cal]])
            ca_fpr_modern = float(mca.mean()) if len(mca) else 0.0
        else:
            ca_fpr_modern = None
    else:
        ben_rows = leaf[y == 0]
        atk_rows = leaf[y == 1]
        offload = float(np.mean([classes[int(l)] == "CLEAR_BENIGN"
                                 for l in ben_rows])) if len(ben_rows) else 0.0
        escape = float(np.mean([classes[int(l)] == "CLEAR_BENIGN"
                                for l in atk_rows])) if len(atk_rows) else 0.0
        ca_fpr = float(np.mean([classes[int(l)] == "CLEAR_ATTACK"
                                for l in ben_rows])) if len(ben_rows) else 0.0
        ca_fpr_modern = None
    n_ca_before = len(clear_attack_before)
    n_ca_after = sum(1 for c in classes.values() if c == "CLEAR_ATTACK")
    return {"offload": offload, "escape": escape, "ca_fpr": ca_fpr,
            "ca_fpr_modern_benign": ca_fpr_modern,
            "n_clear_benign": len(admitted),
            "min_support": min_ben,
            "n_clear_attack_leaves_before": n_ca_before,
            "n_clear_attack_leaves_after": n_ca_after,
            "n_clear_attack_leaves_demoted": len(demoted),
            "clear_attack_benign_collision_rows": (
                clean_col_rows + modern_col_rows),
            "clear_attack_clean_benign_collision_rows": clean_col_rows,
            "clear_attack_modern_benign_collision_rows": modern_col_rows,
            "clear_attack_leaves_with_clean_benign_collisions":
                clean_col_leaves,
            "clear_attack_leaves_with_modern_benign_collisions":
                modern_col_leaves,
            "n_clean_public_cal_benign": n_ben_cal,
            "n_extra_clean_public_benign_collision_rows": n_extra_ben,
            "n_clean_public_benign_collision_cal": n_ben_cal + n_extra_ben,
            "n_modern_cal_benign": n_mod_ben_cal,
            "leaf_class": classes, "leaf_stats": stats}


def tier1_model(Xtr, p_tr, ytr, Xcal=None, ycal=None, eps_frac=0.05,
                min_benign_leaves=4, seed=0, stage_tr=None, stage_cal=None,
                fam_cal=None, sweep=True, modern_cal_benign=None,
                extra_clean_benign_X=None):
    """Depth-4 safety-demoted Tier-1; sweeps attack-weight x min-leaf.

    Selects the candidate maximizing eps=0.05 offload subject to
    attack_escape <= 1.5% and clear-attack FPR <= 0.5%. The optional
    ``modern_cal_benign`` mask (aligned with the cal rows) enforces the
    zero-benign-collision CLEAR_ATTACK rule across both benign cohorts;
    ``extra_clean_benign_X`` adds clean-public benign rows (e.g. stage-1/2
    snapshots) that count as CLEAR_ATTACK collision evidence only.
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
    modc = (None if modern_cal_benign is None
            else np.asarray(modern_cal_benign, dtype=bool))
    if modc is not None and ycal is not None and len(modc) != len(ycal):
        raise ValueError("modern_cal_benign mask length %d != cal rows %d"
                         % (len(modc), len(ycal)))
    if stage_cal is not None and ycal is not None:
        m34c = np.isin(stage_cal, (3, 4))
        if m34c.sum() >= 20:
            Xc, yc = Xcal[m34c], ycal[m34c]
            fc = fam_cal[m34c] if fam_cal is not None else None
            if modc is not None:
                modc = modc[m34c]
    if Xc is not None:
        Xc = Xc[:, INGRESS_FEATS]
    combos = ([(aw, msl) for aw in (0.5, 1.0, 2.0, 4.0)
               for msl in (25, 100, 300)] if sweep else [(1.0, 25)])
    best = None
    for aw, msl in combos:
        dt = DecisionTreeRegressor(max_depth=5, min_samples_leaf=msl,
                                   random_state=seed)
        dt.fit(X, z, sample_weight=1.0 + aw * y)
        ev = _tier1_eval(dt, X, y, Xc, yc, eps_frac, seed, ycal_fam=fc,
                         modern_cal_benign=modc,
                         extra_clean_benign_X=extra_clean_benign_X)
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
               "n_clear_attack_leaves_before":
                   ev["n_clear_attack_leaves_before"],
               "n_clear_attack_leaves_after":
                   ev["n_clear_attack_leaves_after"],
               "n_clear_attack_leaves_demoted":
                   ev["n_clear_attack_leaves_demoted"],
               "clear_attack_benign_collision_rows":
                   ev["clear_attack_benign_collision_rows"],
               "clear_attack_clean_benign_collision_rows":
                   ev["clear_attack_clean_benign_collision_rows"],
               "clear_attack_modern_benign_collision_rows":
                   ev["clear_attack_modern_benign_collision_rows"],
               "sweep_ok": bool(best[0][0])}
    return m


def candidate_a(Xtr, p_tr, weights=None, adv_distill=False,
                 adv_max_rows=200000, seed=1234, hard_neg_mask=None,
                 hard_neg_weight=MODERN_HN_UPWEIGHT, modern_mask=None,
                 modern_scenario=None, modern_share=None):
    """3 disjoint C-I-A experts with optional adversarial distillation.

    Adversarial distillation appends bounded B2/B4 problem-space perturbed
    copies of attack flows (teacher target retained), so the MTD experts
    keep their detection margin under the EoT attacker. Benign
    og_modern_cia hard negatives (``hard_neg_mask``) carry an upweighted
    sample weight through both the clean and the perturbed rows; a
    ``modern_mask`` (train_pool benign AND attacks, never heldout_eval)
    instead targets ``modern_share`` of the gradient via
    modern_cohort_weights.
    """
    z = logit(p_tr)
    hn = (np.zeros(len(p_tr), dtype=bool) if hard_neg_mask is None
          else np.asarray(hard_neg_mask, dtype=bool))
    mod = (np.zeros(len(p_tr), dtype=bool) if modern_mask is None
           else np.asarray(modern_mask, dtype=bool))
    sw = np.ones(len(p_tr), dtype=np.float64)
    sw[hn] = float(hard_neg_weight)
    if mod.any():
        sw = modern_cohort_weights(mod, modern_scenario, base=sw,
                                   target_share=modern_share)
    Xs, Zs, Ws = [Xtr], [z], [sw]
    if adv_distill:
        rng = np.random.RandomState(seed)
        atk = np.where(np.asarray(p_tr) >= 0.5)[0]
        if len(atk) > adv_max_rows:
            atk = atk[::int(np.ceil(len(atk) / float(adv_max_rows)))]
        for _budget, (eps, chaff) in sorted(PS_BUDGETS.items()):
            Xp = np.array([problem_space_perturb(Xtr[i], eps, chaff, rng)
                           for i in atk], dtype=Xtr.dtype)
            Xs.append(Xp)
            Zs.append(z[atk])
            Ws.append(sw[atk])
    Xa = np.vstack(Xs)
    za = np.concatenate(Zs)
    wa = np.concatenate(Ws)
    experts = []
    for vid, feats in VIEWS.items():
        dts = fit_logit_gbdt(Xa[:, feats], za, 6, 4, seed=vid,
                             sample_weight=(wa if (hn.any() or mod.any())
                                            else None))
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
    """30->16->8->1 MLP; trains in float, exports int8 fixed-point.

    Normalization is integer-exact end to end: training consumes the same
    `clamp(((ilog2_q4(x) - mean_q4) * inv_std_q8) >> 8, -127, 127)` values
    the C evaluator computes, so there is no train/serve skew. The std
    floor is 1.0 (inv_std_q8 <= 256) instead of the degenerate 4.0.
    """

    def __init__(self, hidden=(16, 8), seed=0, lr=0.02, epochs=300,
                 momentum=0.9):
        self.hidden = hidden
        self.seed = seed
        self.lr = lr
        self.epochs = epochs
        self.momentum = momentum
        self.params = None
        self._act_max = None
        self._q = None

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

    def _norm_int(self, L):
        """Exactly the C fixed-point input normalization."""
        q = ((np.asarray(L, dtype=np.int64) - self._mean_q4)
             * self._inv_std_q8) >> 8
        return np.clip(q, -127, 127)

    def _transform(self, X):
        from control_plane.v2.distill.export import ilog2_q4

        L = np.vectorize(ilog2_q4)(np.maximum(np.asarray(X), 0))
        return self._norm_int(L)

    def fit(self, X, p, sample_weight=None):
        """Soft-target (Teacher KL) training on integer-normalized inputs."""
        from control_plane.v2.distill.export import ilog2_q4

        X = np.asarray(X, dtype=np.float64)
        L = np.vectorize(ilog2_q4)(np.maximum(X, 0))
        self._mean_q4 = np.round(L.mean(axis=0)).astype(np.int64)
        # std floor 1.0: inv_std_q8 = 256/std <= 256, standardized inputs
        # stay inside the int8 range instead of collapsing to [-1, 4].
        self._std_q4 = np.maximum(L.std(axis=0), 1.0)
        self._inv_std_q8 = np.clip(
            np.round(256.0 / self._std_q4), 1, 256).astype(np.int64)
        Xn = self._norm_int(L).astype(np.float64)
        p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1.0 - 1e-6)
        if sample_weight is not None:
            sw = np.asarray(sample_weight, dtype=np.float64)
            sw = sw / max(1e-9, sw.mean())
        else:
            sw = np.ones(len(p))
        self._init(X.shape[1])
        n = max(1, len(X))
        vel = [[np.zeros_like(w), np.zeros_like(b)]
               for w, b in self.params]
        for _ in range(self.epochs):
            acts = self._forward(Xn)
            out = 1.0 / (1.0 + np.exp(-acts[-1][:, 0]))
            d = (((out - p) * sw) / n)[:, None]
            for i in reversed(range(len(self.params))):
                w, b = self.params[i]
                d_pre = d if i == len(self.params) - 1 \
                    else d * (acts[i + 1] > 0)
                gw = acts[i].T @ d_pre
                gb = d_pre.sum(axis=0)
                vel[i][0] = self.momentum * vel[i][0] + gw
                vel[i][1] = self.momentum * vel[i][1] + gb
                self.params[i][0] = np.clip(
                    self.params[i][0]
                    - self.lr * np.clip(vel[i][0], -1, 1), -5, 5)
                self.params[i][1] = np.clip(
                    self.params[i][1]
                    - self.lr * np.clip(vel[i][1], -1, 1), -5, 5)
                if i > 0:
                    d = d_pre @ w.T
        acts = self._forward(Xn)
        self._act_max = [float(np.abs(a).max()) for a in acts[1:]]
        self._q = None
        return self

    def predict(self, X):
        return 1.0 / (1.0 + np.exp(
            -self._forward(self._transform(X))[-1][:, 0]))

    def quantize(self):
        """Fixed-point int8 export with calibrated per-layer activation scale."""
        layers = []
        s_in = 1.0
        last = len(self.params) - 1
        for i, (w, b) in enumerate(self.params):
            w = np.nan_to_num(w, nan=0.0, posinf=5.0, neginf=-5.0)
            b = np.nan_to_num(b, nan=0.0, posinf=5.0, neginf=-5.0)
            s_w = float(np.max(np.abs(w))) / 127.0 or 1e-9
            wq = np.clip(np.round(w / s_w), -127, 127).astype(int)
            raw = s_w * s_in
            bq = np.round(b / raw).astype(np.int64)
            act_max = self._act_max[i] if self._act_max else 0.0
            # Hidden layers target ~2x the observed activation range in
            # int8 units; the final layer keeps ~10 bits of logit resolution.
            target = (act_max / 8.0 if i == last else 2.0 * act_max) / 127.0
            target = max(target, 1e-6)
            shift = int(round(np.log2(target / raw))) if target > raw else 0
            shift = max(0, min(30, shift))
            layers.append({"in": w.shape[0], "out": w.shape[1],
                           "shift": shift, "weights": wq.T.tolist(),
                           "bias": [int(v) for v in bq]})
            s_in = raw * (2 ** shift)
        return MLPModel("tinymlp_int8", layers,
                        mean_q4=[int(v) for v in self._mean_q4],
                        inv_std_q8=[int(v) for v in self._inv_std_q8])

    def predict_int(self, X):
        if self._q is None:
            self._q = self.quantize()
        return self._q.predict_int_many(X)

    def activation_bounds(self, X):
        """Diagnostic: int32 accumulator min/max per layer of the int path."""
        q = self.quantize()
        act = np.array([q.quantize_input(x) for x in X], dtype=np.int64)
        bounds = []
        for k, ly in enumerate(q.layers):
            acc = (act @ np.array(ly["weights"], dtype=np.int64).T
                   + np.array(ly["bias"], dtype=np.int64))
            bounds.append({"layer": k, "acc_min": int(acc.min()),
                           "acc_max": int(acc.max()),
                           "shift": int(ly["shift"])})
            act = acc >> ly["shift"]
            if k != len(q.layers) - 1:
                act = np.maximum(act, 0)
        return bounds
