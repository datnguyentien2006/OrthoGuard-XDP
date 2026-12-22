#!/usr/bin/env python3
"""Phase 2C evaluation blocks: stage scorecards, cascade, salt-aware EoT.

Imported by distill/evaluator.py; keeps that file focused.
"""
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402

FEATS = schema_v2.FEATURE_COLUMNS
MUTABLE = [0, 1, 4, 8, 11, 7, 18, 19, 20]


def _m(y, s):
    from control_plane.v2.distill import evaluator as EV

    return EV.metrics(y, s)


def constrain(xp):
    """Physical constraints: min <= ewma <= max, span = max-min."""
    from control_plane.v2.distill import students as S

    return S.constrain_features(xp)


def perturb(x, eps_frac, chaff, rng):
    """The single physical perturbation operator (shared with AdvTrain)."""
    from control_plane.v2.distill import students as S

    return S.problem_space_perturb(x, eps_frac, chaff, rng)


def stage_mask(stage, lo, hi):
    return (stage >= lo) & (stage <= hi)


def stage12_scorecard(dte, scores, teacher_scores):
    mask = stage_mask(dte["stage"], 1, 2)
    y = dte["y"][mask]
    out = {"n": int(mask.sum()), "n_benign": int((y == 0).sum()),
           "n_attack": int((y == 1).sum()), "models": {}}
    for name in ("tier0_5", "vanilla", "advtrain"):
        out["models"][name] = _m(y, scores[name][mask])
    if teacher_scores is not None:
        out["models"]["teacher"] = _m(y, teacher_scores[mask])
    return out


def stage34_scorecard(dte, scores, teacher_scores, models):
    mask = stage_mask(dte["stage"], 3, 4)
    y = dte["y"][mask]
    out = {"n": int(mask.sum()), "models": {}}
    for name in ("og_v2_gbdt_mtd", "og_v2_nomtd", "tiny_mlp_int8",
                 "static_gbdt", "vanilla", "advtrain", "tier1_eps05"):
        out["models"][name] = _m(y, scores[name][mask])
    if teacher_scores is not None:
        out["models"]["teacher"] = _m(y, teacher_scores[mask])
    per_family = {}
    for fam in sorted(set(dte["fam"][mask].tolist())):
        fm = mask & (dte["fam"] == fam)
        per_family[str(fam)] = {
            name: _m(dte["y"][fm], scores[name][fm])
            for name in ("og_v2_gbdt_mtd", "tiny_mlp_int8", "vanilla")}
    out["per_cia_family"] = per_family
    out["tier1"] = {}
    for name in ("tier1_eps0", "tier1_eps05"):
        v = models[name].views
        out["tier1"][name] = {
            "n_clear_benign_leaves": v["n_clear_benign_leaves"],
            "n_clear_attack_leaves": sum(
                1 for c in v["leaf_class"].values() if c == "CLEAR_ATTACK"),
            "offload_rate": v["offload_benign"],
            "attack_escape_rate": v["attack_escape"],
            "clear_attack_fpr": v["clear_attack_benign_fpr"],
            "eps_frac": v["eps_frac"]}
    return out


def _flow_rows_order(dte):
    order = {}
    for i, (uid, pkt) in enumerate(zip(dte["uid"], dte["pkt_idx"])):
        order.setdefault(uid, []).append((int(pkt), i))
    for uid in order:
        order[uid].sort()
    return order


def flow_cascade(dte, scores, models, t05_thr=None, mtd_thr=0,
                  mtd_thr_short=None, tier2_model="og_v2_gbdt_mtd",
                  sum_thr=None, sum_scale=None, tie_thr=None,
                  strict_tier2=True):
    """Exact Phase 3-style causal cascade at the flow level.

    Tau-0.5 comes from the calibrated Tier-0.5 view (or an explicit
    operating point), Tau-2 is calibrated on stage 3/4 benign for deep
    snapshots, and Tau-2-short on stage 1/2 benign for early snapshots;
    short flows fall back to BOTH calibrated heads instead of silently
    defaulting to benign.

    strict_tier2 (default True) makes early-only flows (no deep snapshot)
    a pure function of the SHARED stages: the Tier-0.5 alarm (tau_05, no
    tie-break) and the Tier-1 leaf classes only. No Tier-2 score, fused
    threshold or tie-break enters those decisions, so swapping the Tier-2
    scorer cannot move short-flow predictions - only genuinely escalated
    deep flows can differ between Tier-2 candidates. It is the default so
    the headline cascade is strict everywhere (Table 4 included).
    """
    from control_plane.v2.distill import evaluator as EV

    t05 = models["tier0_5"]
    t1 = models["tier1_eps05"]
    ka = t1.views["leaf_class"]
    thr05 = t05.threshold if t05_thr is None else int(t05_thr)
    thr2s = mtd_thr if mtd_thr_short is None else int(mtd_thr_short)
    mtd = scores[tier2_model]
    t05s = scores["tier0_5"]
    sc05, sc2 = sum_scale if sum_scale else (1.0, 1.0)

    def fused(i):
        return t05s[i] / sc05 + mtd[i] / sc2

    def fused_alarm(i):
        return sum_thr is not None and fused(i) > sum_thr

    def t05_alarm(i):
        # rows tied at the calibrated Tier-0.5 threshold spend the remaining
        # FPR budget in Tier-2 score order instead of being admitted blind
        if t05s[i] > thr05:
            return True
        return (not strict_tier2 and tie_thr is not None
                and t05s[i] == thr05 and mtd[i] > tie_thr)

    decided = {}
    missed_avail = {}
    order = _flow_rows_order(dte)
    for uid, rows in order.items():
        y = max(int(dte["y"][i]) for _, i in rows)
        pred, at = 0, "tier05_short"
        for pkt, i in rows:  # causal order
            if pkt <= 3 and t05_alarm(i):
                pred, at = 1, "tier05"
                break
        if at != "tier05":
            deep = [(pk, i) for pk, i in rows if pk >= 6]
            if not deep:
                if strict_tier2:
                    # early-only flow: shared Tier-0.5 alarm + Tier-1 leaves
                    # only (no Tier-2 score, no fused/tie thresholds)
                    pred = 1 if any(
                        t05_alarm(i)
                        or ka.get(t1.leaf_index(dte["X"][i]))
                        == "CLEAR_ATTACK" for _, i in rows) else 0
                else:
                    # short flow: use EVERY early snapshot (not just the
                    # first), including Tier-1 CLEAR_ATTACK leaves reached
                    # early
                    pred = 1 if any(
                        t05_alarm(i) or mtd[i] > thr2s or fused_alarm(i)
                        or ka.get(t1.leaf_index(dte["X"][i])) == "CLEAR_ATTACK"
                        for _, i in rows) else 0
                at = "tier05_short"
            else:
                at = "no_decision"
                for pkt, i in deep:
                    lc = ka.get(t1.leaf_index(dte["X"][i]), "ESCALATE")
                    if lc == "CLEAR_ATTACK":
                        pred, at = 1, "tier1_fastdrop"
                        break
                    # a CLEAR_BENIGN fast-pass must not skip the Tier-2 check
                    # on that same snapshot
                    if mtd[i] > mtd_thr:
                        pred, at = 1, "tier2"
                    elif lc == "CLEAR_BENIGN" and pkt == 6 and pred == 0:
                        at = "tier1_fastpass"
                if at == "no_decision":
                    # last chance: any snapshot of this flow (early included)
                    if any(t05_alarm(i)
                           or mtd[i] > (mtd_thr if pk >= 6 else thr2s)
                           or fused_alarm(i)
                           or ka.get(t1.leaf_index(dte["X"][i]))
                           == "CLEAR_ATTACK" for pk, i in rows):
                        pred, at = 1, "fallback_any"
        decided[uid] = (y, pred, at)
        if dte["fam"][rows[0][1]] == 1 and y == 1 and pred == 0:
            key = (EV.sub_name(dte, rows[0][1]), at)
            missed_avail[key] = missed_avail.get(key, 0) + 1
    ys = np.array([v[0] for v in decided.values()], dtype=np.int64)
    ps = np.array([v[1] for v in decided.values()], dtype=np.int64)
    did_seq = np.array([dte["did"][rows[0][1]]
                        for rows in order.values()], dtype=np.int64)
    per_ds = {}
    for k, yy_ in enumerate(ys):
        ds = dte["dataset_names"][int(did_seq[k])]
        s = per_ds.setdefault(ds, {"flows": 0, "attacks": 0, "caught": 0})
        s["flows"] += 1
        if yy_ == 1:
            s["attacks"] += 1
            s["caught"] += int(ps[k] == 1)
    for s in per_ds.values():
        s["recall"] = (round(s["caught"] / s["attacks"], 6)
                       if s["attacks"] else None)
    margins = {}
    for uid, rows in order.items():
        if decided[uid][0] != 1:
            continue
        ds = dte["dataset_names"][int(dte["did"][rows[0][1]])]
        mg = margins.setdefault(ds, {"t05": [], "mtd": []})
        mg["t05"].append(max(t05s[i] for _, i in rows))
        mg["mtd"].append(max(mtd[i] for _, i in rows))
    for ds, mg in margins.items():
        a = np.asarray(mg["t05"], dtype=np.float64)
        b = np.asarray(mg["mtd"], dtype=np.float64)
        per_ds[ds].update({
            "t05_margin_median": round(float(np.median(a - thr05)), 1),
            "t05_margin_p90": round(float(np.quantile(a - thr05, 0.9)), 1),
            "mtd_margin_median": round(float(np.median(b - mtd_thr)), 1),
            "mtd_margin_p90": round(float(np.quantile(b - mtd_thr, 0.9)), 1)})
    tiers = {}
    tier_stats = {}
    for yy_, pp_, at in decided.values():
        tiers[at] = tiers.get(at, 0) + 1
        s = tier_stats.setdefault(at, {"flows": 0, "attacks": 0, "caught": 0})
        s["flows"] += 1
        s["attacks"] += int(yy_ == 1)
        s["caught"] += int(yy_ == 1 and pp_ == 1)
    n = max(1, len(ys))  # ratio denominator only - never the reported count
    tp = int(((ps == 1) & (ys == 1)).sum())
    fp = int(((ps == 1) & (ys == 0)).sum())
    fn = int(((ps == 0) & (ys == 1)).sum())
    score_vec = np.array([max(mtd[i] for _, i in rows)
                          for rows in order.values()], dtype=np.int64)
    short = np.array([max(pk for pk, _ in rows) <= 5
                      for rows in order.values()], dtype=bool)
    fam_arr = np.array([dte["fam"][rows[0][1]] for rows in order.values()],
                       dtype=np.int64)
    did_arr = np.array([dte["did"][rows[0][1]] for rows in order.values()],
                       dtype=np.int64)
    try:
        mawi_code = dte["dataset_names"].index("mawi_benign")
    except ValueError:
        mawi_code = -1
    clean = did_arr != mawi_code
    per_fam = {}
    for fam in sorted(set(fam_arr.tolist())):
        if int(fam) == 0:
            continue
        idx = fam_arr == fam
        yy, pp = ys[idx], ps[idx]
        per_fam[str(int(fam))] = {
            "recall": round(float(pp[yy == 1].mean()) if (yy == 1).any()
                            else 0.0, 6),
            "n": int(idx.sum()),
            "attacks": int((yy == 1).sum())}
    ben = ys == 0
    return {
        "flows": int(len(ys)),
        "f1": round(2 * tp / max(1, 2 * tp + fp + fn), 6),
        "recall": round(tp / max(1, tp + fn), 6),
        "fpr": round(fp / max(1, fp + int(((ps == 0) & (ys == 0)).sum())), 6),
        "clean_non_mawi_fpr": round(
            float(ps[ben & clean].mean()) if (ben & clean).any() else 0.0, 6),
        "pr_auc": round(_m(ys, score_vec)["pr_auc"] or 0.0, 6),
        "short_flow_recall": round(float(
            ps[short][ys[short] == 1].mean())
            if (short & (ys == 1)).any() else 0.0, 6),
        "short_flow_fpr": round(float(
            ps[short][ys[short] == 0].mean())
            if (short & (ys == 0)).any() else 0.0, 6),
        "per_cia_family_recall": per_fam,
        "availability_missed_by_subtype_decided_at": {
            "%s|%s" % k: v for k, v in sorted(missed_avail.items())},
        "decision_tiers": {k: round(v / n, 4) for k, v in tiers.items()},
        "tier_stats": tier_stats,
        "per_dataset_recall": per_ds,
        "thresholds": {"tier2_model": tier2_model, "tau_05": thr05,
                       "tau_2": int(mtd_thr),
                       "tau_2_short": None if strict_tier2 else int(thr2s),
                       "strict_tier2": bool(strict_tier2)},
    }


def tie_threshold(scores_cal, tier2_model, benign_mask, t05_thr, target):
    """Tier-2 cut for rows tied at the Tier-0.5 threshold under a FPR budget."""
    bm = np.asarray(benign_mask, dtype=bool)
    ben_t05 = np.asarray(scores_cal["tier0_5"])[bm]
    ben_mtd = np.asarray(scores_cal[tier2_model])[bm]
    budget = int(round(len(ben_t05) * target))
    rem = budget - int((ben_t05 > t05_thr).sum())
    tied = np.sort(ben_mtd[ben_t05 == t05_thr])
    if rem <= 0 or not len(tied):
        return None
    if rem >= len(tied):
        return int(tied[0]) - 1
    return int(tied[len(tied) - rem])


def fused_threshold(scores_cal, tier2_model, benign_mask, target):
    """Scale-invariant fused (Tier-0.5 + Tier-2) threshold at a target FPR."""
    from control_plane.v2.distill import students as S

    s05 = np.asarray(scores_cal["tier0_5"], dtype=np.float64)
    s2 = np.asarray(scores_cal[tier2_model], dtype=np.float64)
    m = np.asarray(benign_mask, dtype=bool)
    sc05 = max(1.0, float(np.std(s05[m])) if m.any() else 1.0)
    sc2 = max(1.0, float(np.std(s2[m])) if m.any() else 1.0)
    thr, fpr = S.calibrate_tau(s05 / sc05 + s2 / sc2, m, target)
    return thr, (sc05, sc2), fpr


def flow_operating_curve(dcal, dte, scores_cal, scores_test, models,
                         targets=(0.005, 0.01, 0.015, 0.02),
                         tier2_models=("og_v2_gbdt_mtd", "og_v2_nomtd",
                                       "tiny_mlp_int8"),
                         strict_tier2=True):
    """4-point FPR operating curve for the end-to-end cascade.

    Both heads are recalibrated on the calibration split at every target
    benign FPR (Tier-0.5 on stage 1/2 benign, Tier-2 on stage 3/4 benign,
    both from the clean public cohort: og_modern_cia is excluded) and the
    cascade is replayed for each Tier-2 scorer.

    strict_tier2=True (default) replays with flow_cascade(strict_tier2=True):
    early-only flows are decided by the shared Tier-0.5 + Tier-1 stages, so
    the 3 Tier-2 candidates see the exact same short-flow decisions at each
    FPR target and only genuinely escalated deep flows vary.
    """
    from control_plane.v2.dataset_hygiene import MODERN_DATASET_ID
    from control_plane.v2.distill import evaluator as EV
    from control_plane.v2.distill import students as S

    cal_y = np.asarray(dcal["y"])
    cal_stage = np.asarray(dcal["stage"])
    # tau calibration uses clean public cal quantiles only: the modern
    # cohort has its own holdout FPR card and must never set these taus.
    modern = EV.dataset_mask(dcal, MODERN_DATASET_ID)
    clean_ben = (cal_y == 0) & ~modern
    ben12 = clean_ben & np.isin(cal_stage, (1, 2))
    ben34 = clean_ben & np.isin(cal_stage, (3, 4))
    if int(ben12.sum()) < 20:
        ben12 = clean_ben
    if int(ben34.sum()) < 20:
        ben34 = clean_ben
    out = {}
    for tgt in targets:
        tau05, fpr05 = S.calibrate_tau(scores_cal["tier0_5"], ben12, tgt)
        row = {"target_cal_fpr": tgt, "tau_05": tau05,
               "tau_05_cal_fpr": fpr05, "strict_tier2": bool(strict_tier2),
               "tau_calibration_cohort": "clean public "
                                         "(og_modern_cia excluded)",
               "n_clean_cal_benign": {"stage12": int(ben12.sum()),
                                      "stage34": int(ben34.sum())},
               "models": {}}
        for name in tier2_models:
            if name not in scores_cal or name not in scores_test:
                continue
            tau2, fpr2 = S.calibrate_tau(scores_cal[name], ben34, tgt)
            if strict_tier2:
                tau_sum = sum_scale = fpr_sum = tau_tie = None
            else:
                tau_sum, sum_scale, fpr_sum = fused_threshold(
                    scores_cal, name, ben12, tgt)
                tau_tie = tie_threshold(scores_cal, name, ben12, tau05, tgt)
            c = flow_cascade(dte, scores_test, models, t05_thr=tau05,
                             mtd_thr=tau2, mtd_thr_short=tau2,
                             tier2_model=name, sum_thr=tau_sum,
                             sum_scale=sum_scale, tie_thr=tau_tie,
                             strict_tier2=strict_tier2)
            row["models"][name] = {
                "recall": c["recall"], "f1": c["f1"],
                "short_flow_recall": c["short_flow_recall"],
                "per_cia_family_recall": c["per_cia_family_recall"],
                "overall_fpr": c["fpr"],
                "clean_non_mawi_fpr": c["clean_non_mawi_fpr"],
                "decision_tiers": c["decision_tiers"],
                "tau_2": tau2, "tau_2_cal_fpr": fpr2,
                "tau_sum": tau_sum, "tau_sum_cal_fpr": fpr_sum,
                "sum_scale": ([round(v, 6) for v in sum_scale]
                              if sum_scale else None),
                "tau_tie": tau_tie,
                "strict_tier2": bool(strict_tier2)}
        out["target_%.1fpct" % (100.0 * tgt)] = row
    return out


def flow_cascade_vec(flow_hash, y, fam, stage, t05_score, t05_thr, t1_code,
                     mtd_score, mtd_thr=0):
    """Vectorized flow-level cascade (np.argsort + reduceat, no dicts).

    t1_code per row: 0 = no Tier-1 decision, 1 = fast-pass, 2 = fast-drop.
    Short means eval_stage in {1, 2} (EARLY_PKT1/EARLY_PKT3), exactly the
    stage range Tau-0.5 is calibrated on - never every flow.
    Returns flow-level predictions, decision codes and metrics inputs.
    """
    order = np.argsort(flow_hash, kind="mergesort")
    hs = flow_hash[order]
    starts = np.flatnonzero(np.concatenate(([True], hs[1:] != hs[:-1])))
    st = stage[order]
    t05 = t05_score[order]
    code = t1_code[order]
    mtd = mtd_score[order]
    yy = y[order]
    ff = fam[order]
    short_alarm = ((t05 > t05_thr) & (st <= 2)).astype(np.int8)
    has05 = np.maximum.reduceat(short_alarm, starts)
    has_fd = np.maximum.reduceat((code == 2).astype(np.int8), starts)
    has_t2 = np.maximum.reduceat(
        ((code == 0) & (mtd > mtd_thr)).astype(np.int8), starts)
    has_fp = np.maximum.reduceat((code == 1).astype(np.int8), starts)
    max_stage = np.maximum.reduceat(st, starts)
    first_alarm = (((t05 > t05_thr) | (mtd > mtd_thr))[starts]).astype(np.int8)
    y_flow = np.maximum.reduceat(yy, starts)
    fam_flow = np.maximum.reduceat(ff, starts)
    short = max_stage <= 2
    pred = np.where(has05 == 1, 1,
                    np.where(has_fd == 1, 1,
                             np.where(has_t2 == 1, 1,
                                      np.where(short == 1, first_alarm, 0))))
    at = np.where(has05 == 1, 0,
                  np.where(has_fd == 1, 1,
                           np.where(has_t2 == 1, 2,
                                    np.where(short == 1, 3,
                                             np.where(has_fp == 1, 4, 5)))))
    return {"y": y_flow, "pred": pred, "fam": fam_flow, "decided_at": at,
            "n_flows": int(len(starts))}


def cascade_metrics_vec(c):
    y, p = c["y"], c["pred"]
    tp = int(((p == 1) & (y == 1)).sum())
    fp = int(((p == 1) & (y == 0)).sum())
    fn = int(((p == 0) & (y == 1)).sum())
    tn = int(((p == 0) & (y == 0)).sum())
    per_fam = {}
    for fam in np.unique(c["fam"]):
        mask = c["fam"] == fam
        pos = mask & (y == 1)
        per_fam[str(int(fam))] = {
            "n": int(mask.sum()),
            "recall": round(float(p[pos].mean()), 6) if pos.any() else None}
    tiers = {}
    for k, name in enumerate(("tier05", "tier1_fastdrop", "tier2",
                              "tier05_short", "tier1_fastpass",
                              "no_decision")):
        tiers[name] = round(float((c["decided_at"] == k).mean()), 4)
    return {"flows": c["n_flows"],
            "f1": round(2 * tp / max(1, 2 * tp + fp + fn), 6),
            "recall": round(tp / max(1, tp + fn), 6),
            "fpr": round(fp / max(1, fp + tn), 6),
            "per_cia_family_recall": per_fam,
            "decision_tiers": tiers}


def _populated(obj):
    """Count non-null numeric leaves in a nested scorecard dict."""
    if isinstance(obj, dict):
        return sum(_populated(v) for v in obj.values())
    return 0 if obj is None else 1


def modern_scorecard(dte, scores, models, tau_2=None, t05_thr=None,
                      t1_code=None):
    """Hard-negative scorecard on og_modern_cia heldout rows only.

    End-to-end (`e2e`) is the cascade decision, not a raw uncalibrated cut:
    a row is e2e-positive when the Tier-0.5 early head fires
    (``t05 > t05_thr``) OR the Tier-2 head exceeds its calibrated operating
    point (``mtd > tau_2``) OR - when ``t1_code`` is supplied - Tier-1
    demotes it to CLEAR_ATTACK (``t1_code == 2``, the flow_cascade_vec
    convention). ``tau_2=None`` keeps the raw Tier-2 cut at 0 but still
    includes the Tier-0.5 alarm, so the e2e rate can never fall below the
    Tier-0.5 rate; ``t05_thr=None`` uses the frozen Tier-0.5 threshold.
    ``e2e_rule`` in the returned dict records exactly which rule was used.
    """
    from control_plane.v2.distill import evaluator as EV

    mask = EV.dataset_mask(dte, "og_modern_cia")
    if not mask.any():
        return {"skipped": "no og_modern_cia rows in the test split",
                "populated_scenarios": 0}
    mtd = scores["og_v2_gbdt_mtd"]
    t05s = scores["tier0_5"]
    t05 = models["tier0_5"]
    thr05 = int(t05.threshold) if t05_thr is None else int(t05_thr)
    tau2 = 0 if tau_2 is None else int(tau_2)
    e2e = (np.asarray(t05s) > thr05) | (np.asarray(mtd) > tau2)
    e2e_rule = ("cascade: t05 > t05_thr OR mtd > tau_2"
                if tau_2 is not None
                else "cascade: t05 > t05_thr OR mtd > 0 (tau_2 default)")
    if t1_code is not None:
        e2e = e2e | (np.asarray(t1_code) == 2)
        e2e_rule += " OR tier1 CLEAR_ATTACK"

    def rows(prefix):
        return mask & EV.sub_mask_prefix(dte, prefix)

    def rate(idx):
        return round(float(e2e[idx].mean()), 6) if idx.any() else None

    def t05_rate(idx):
        return (round(float((t05s[idx] > thr05).mean()), 6)
                if idx.any() else None)

    ka = models["tier1_eps05"].views["leaf_class"]
    keep = rows("modern_benign_keepalive")
    keep_uid = {}
    for i in np.where(keep)[0]:
        keep_uid.setdefault(dte["uid"][i], []).append(i)
    survived = sum(
        1 for r in keep_uid.values()
        if any(ka.get(models["tier1_eps05"].leaf_index(dte["X"][i]),
                      "ESCALATE") != "CLEAR_ATTACK" for i in r))
    atk_all = rows("modern_atk_")
    ben_all = rows("modern_benign_")
    out = {
        "dns_tunnel_vs_cdn": {
            "tunnel_tier05_rate": t05_rate(rows("modern_atk_dns_tunnel")),
            "cdn_dns_tier05_fpr": t05_rate(rows("modern_benign_dns_cdn")),
            "normal_dns_tier05_fpr": t05_rate(rows("modern_benign_dns_normal")),
            "tunnel_e2e_rate": rate(rows("modern_atk_dns_tunnel")),
            "cdn_dns_e2e_fpr": rate(rows("modern_benign_dns_cdn"))},
        "bulk_exfil_vs_chunked_upload": {
            "exfil_e2e_rate": rate(rows("modern_atk_bulk_tls_exfil")),
            "chunked_upload_e2e_fpr": rate(rows("modern_benign_chunked"))},
        "portscan_regimes": {
            "stealth_recall": rate(rows("modern_atk_stealth")),
            "fast_recall": rate(rows("modern_atk_fast"))},
        "keepalive_survival": (round(survived / len(keep_uid), 4)
                               if keep_uid else None),
        "compound_and_modern_dos": {
            k: rate(rows("modern_atk_" + k)) for k in
            ("http2_rapid_reset", "slowloris", "rudy", "slowread",
             "https_c2_beacon", "keepalive_mimicry")},
        "extra_regimes": {
            k: rate(rows("modern_atk_" + k)) for k in
            ("cred_stuffing_api", "reverse_shell_dump", "syn_ack_udp_flood",
             "http_sqli_abuse")},
        "compound": {
            "any_modern_attack_rate": rate(atk_all),
            "any_modern_benign_fpr": rate(ben_all)},
    }
    # scenario count is fixed before metadata is appended (22 scenarios)
    out["populated_scenarios"] = _populated(out)
    out["e2e_rule"] = e2e_rule
    out["tau_05"] = thr05
    out["tau_2"] = None if tau_2 is None else tau2
    dt = out["dns_tunnel_vs_cdn"]
    if dt["tunnel_e2e_rate"] is not None \
            and dt["tunnel_tier05_rate"] is not None:
        assert dt["tunnel_e2e_rate"] >= dt["tunnel_tier05_rate"], (
            "e2e cascade (%s) must dominate the Tier-0.5 rate: %s < %s"
            % (e2e_rule, dt["tunnel_e2e_rate"], dt["tunnel_tier05_rate"]))
    return out


_U64 = np.uint64


def _splitmix64(x):
    """Deterministic uint64 avalanche hash (splitmix64) over an array."""
    x = np.asarray(x, dtype=np.uint64) + _U64(0x9E3779B97F4A7C15)
    x = (x ^ (x >> _U64(30))) * _U64(0xBF58476D1CE4E5B9)
    x = (x ^ (x >> _U64(27))) * _U64(0x94D049BB133111EB)
    return x ^ (x >> _U64(31))


def flow_salt(flow_uid_hash):
    """Per-flow secret salt permutation index in {0,1,2} (24:13:13 view).

    Deterministic in the flow hash: splitmix64(flow_uid) % 3. Unknown to the
    attacker, identical across reruns and across the clean/adv evaluations.
    """
    return (_splitmix64(flow_uid_hash) % _U64(3)).astype(np.int64)


def _salt_perm_scores(es):
    """(n, 3) expert scores -> (n, 3) symmetric C-I-A salt permutation scores."""
    es = np.asarray(es, dtype=np.int64)
    return np.stack([(24 * es[:, p] + 13 * es[:, (p + 1) % 3]
                      + 13 * es[:, (p + 2) % 3]) // 50 for p in range(3)], axis=1)


def _salt_perm_scores_nd(es):
    """(..., 3) expert scores -> (..., 3) permutation scores on the last axis."""
    es = np.asarray(es, dtype=np.int64)
    return _salt_perm_scores(es.reshape(-1, 3)).reshape(es.shape)


EOT_SRC_TEST, EOT_SRC_CAL = 0, 1


def eot_sample_arrays(dcal, dte, tagged):
    """Materialize source-tagged EoT indices into per-row arrays.

    ``tagged`` holds ``[source, index]`` rows: source EOT_SRC_TEST indexes
    dte, source EOT_SRC_CAL indexes dcal. Returns the concatenated
    ``X``/``y``/``fam``/``uid`` arrays in sample order.
    """
    tagged = np.asarray(tagged, dtype=np.int64).reshape(-1, 2)
    src, pos = tagged[:, 0], tagged[:, 1]
    out = {}
    for key in ("X", "y", "fam", "uid"):
        a_te = np.asarray(dte[key])
        cat = np.concatenate([a_te, np.asarray(dcal[key])])
        # dcal positions are offset past dte; the row order of `tagged` is
        # preserved exactly (the benign cal fill must stay in its slot)
        out[key] = cat[pos + (src == EOT_SRC_CAL) * len(a_te)]
    return out


def balanced_eot_sample(dcal, dte, n_ben=1500, n_atk=1500):
    """Guaranteed 2-class EoT sample: clean test benign + C-I-A stratified attacks.

    Every row is source-tagged: ``[0, i]`` indexes dte, ``[1, j]`` indexes
    dcal. Benign rows come from dte first and are filled from dcal only when
    dte is short, so a cal position is never used to index dte. Each sampled
    benign row is asserted to be truly benign in its own source view;
    materialize the sample with eot_sample_arrays().
    """
    ben = [(EOT_SRC_TEST, int(i)) for i in np.where(dte["y"] == 0)[0]]
    ben_src = "test"
    if len(ben) < n_ben:
        ben += [(EOT_SRC_CAL, int(i)) for i in np.where(dcal["y"] == 0)[0]]
        ben_src = "test+cal_fill"
    ben = ben[:n_ben]
    for code, i in ben:
        view = dte if code == EOT_SRC_TEST else dcal
        assert int(view["y"][i]) == 0, (
            "sampled benign row %d of source %d is not benign" % (i, code))
    pools = [np.where((dte["y"] == 1) & (dte["fam"] == f))[0] for f in (1, 2, 3)]
    atk, cursor = [], [0, 0, 0]
    while len(atk) < n_atk and any(cursor[k] < len(pools[k]) for k in range(3)):
        for k in range(3):
            if cursor[k] < len(pools[k]) and len(atk) < n_atk:
                atk.append(int(pools[k][cursor[k]]))
                cursor[k] += 1
    if len(atk) < n_atk:  # any remaining attack rows
        used = set(atk)
        atk += [int(i) for i in np.where(dte["y"] == 1)[0]
                if int(i) not in used][:n_atk - len(atk)]
    tagged = np.array(ben + [(EOT_SRC_TEST, i) for i in atk],
                      dtype=np.int64).reshape(-1, 2)
    sample = eot_sample_arrays(dcal, dte, tagged)
    y = sample["y"]
    if len(np.unique(y)) < 2:
        raise RuntimeError("EoT sample must contain both classes")
    return tagged, {"n_benign": int((y == 0).sum()),
                    "n_attack": int((y == 1).sum()),
                    "benign_source": ben_src,
                    "n_benign_from_test": sum(1 for c, _ in ben
                                              if c == EOT_SRC_TEST),
                    "n_benign_from_cal": sum(1 for c, _ in ben
                                             if c == EOT_SRC_CAL),
                    "attack_per_family": {
                        str(f): int(((y == 1)
                                     & (sample["fam"] == f)).sum())
                        for f in (1, 2, 3)}}


def _eot_sample_assert(sample, meta):
    """The EoT sample must be 2-class and C-I-A stratified (hard contract)."""
    y = sample["y"]
    assert len(np.unique(y)) == 2, "EoT sample must be 2-class: %s" % meta
    assert meta["n_benign"] > 0 and meta["n_attack"] > 0, meta
    missing = [k for k in ("1", "2", "3")
               if meta["attack_per_family"].get(k, 0) <= 0]
    assert not missing, (
        "EoT attack sample not C-I-A stratified (missing families %s): %s"
        % (missing, meta))


def eot_salt_aware(models, dcal, dte, seed=7, n_ben=1500, n_atk=1500,
                   n_candidates=5, n_cal=500):
    """White-box EoT with salt-unaware vs salt-known MTD split.

    Every flow carries an ACTUAL per-flow secret salt
    p = splitmix64(flow_uid_hash) % 3. ``salt_unaware`` is scored with that
    permutation while the adversary - who cannot see the salt - optimizes
    each candidate against the expected weights (the mean over the 3
    permutations) and we report the salted score of the candidate it picks.
    ``salt_known`` takes the min over candidates AND permutations.
    ``og_v2_nomtd`` keeps the true 1:1:1 expert weights (never permuted).

    The ``n_candidates`` random perturbations are generated ONCE per row and
    EVERY model is scored on the SAME candidate set, so model comparisons
    are paired. The reported statistic is min-of-N for ALL models, and each
    threshold is calibrated at 1.5% benign FPR on that same min-of-N
    statistic over ``n_cal`` benign cal rows with a fresh candidate set
    (never on the clean score, which is a different statistic).
    """
    from control_plane.v2.distill.students import calibrate_tau

    rng = np.random.RandomState(seed)
    tagged, sample_meta = balanced_eot_sample(dcal, dte, n_ben, n_atk)
    sample = eot_sample_arrays(dcal, dte, tagged)
    _eot_sample_assert(sample, sample_meta)
    X, y = sample["X"], sample["y"]
    salt = flow_salt(sample["uid"])
    rows = np.arange(len(X))
    static = {"static_gbdt": models["static_gbdt"],
              "vanilla": models["vanilla"], "advtrain": models["advtrain"]}
    ex = [models["expert_%d" % k] for k in range(3)]
    mlp = models["tiny_mlp_int8"]
    cb = np.where(np.asarray(dcal["y"]) == 0)[0][:n_cal]
    Xcb = dcal["X"][cb]
    salt_cb = flow_salt(dcal["uid"][cb])
    rows_cb = np.arange(len(Xcb))
    ones = np.ones(len(Xcb), dtype=bool)
    # clean (unperturbed) scores
    clean_ex = np.array([[e.predict_int(x) for e in ex] for x in X],
                        dtype=np.int64)
    clean_perm = _salt_perm_scores(clean_ex)
    clean = {"og_v2_gbdt_mtd": {
                 "salt_unaware": clean_perm[rows, salt],
                 "salt_known": clean_perm.min(axis=1)},
             "og_v2_nomtd": clean_ex.sum(axis=1) // 3,
             "tiny_mlp_int8": mlp.predict_int_many(X)}
    for name, mdl in static.items():
        clean[name] = np.array([mdl.predict_int(x) for x in X])

    def cell(clean_s, adv_s, t):
        return {"threshold_cal_1p5": int(t),
                "roc_auc_clean": _m(y, clean_s)["roc_auc"],
                "roc_auc_adv": _m(y, adv_s)["roc_auc"],
                "det_rate_clean_at_thr": round(
                    float((clean_s[y == 1] > t).mean()), 6),
                "det_rate_adv_at_thr": round(
                    float((adv_s[y == 1] > t).mean()), 6),
                "fpr_clean_at_thr": round(
                    float((clean_s[y == 0] > t).mean()), 6),
                "fpr_adv_at_thr": round(
                    float((adv_s[y == 0] > t).mean()), 6)}

    out = {"sample": sample_meta,
           "statistic": "min_of_%d" % n_candidates,
           "threshold_calibration":
               "1.5%% benign FPR on the same min-of-%d statistic over cal "
               "benign rows with a fresh candidate set" % n_candidates,
           "salt": {"derivation": "splitmix64(flow_uid_hash) % 3",
                    "n_sample": int(len(salt)),
                    "histogram": {str(k): int((salt == k).sum())
                                  for k in (0, 1, 2)}}}
    for budget, eps, chaff in ((2, 0.15, 2), (4, 0.35, 6)):
        rng_cal = np.random.RandomState(seed + 100 + budget)
        # ONE shared candidate set per row - every model scores the same rows
        cands = np.array([[perturb(x, eps, chaff, rng)
                           for _ in range(n_candidates)] for x in X])
        cal_cands = np.array([[perturb(x, eps, chaff, rng_cal)
                               for _ in range(n_candidates)] for x in Xcb])
        es_t = np.array([[[e.predict_int(c) for e in ex] for c in row]
                         for row in cands], dtype=np.int64)
        es_c = np.array([[[e.predict_int(c) for e in ex] for c in row]
                         for row in cal_cands], dtype=np.int64)
        perm_t = _salt_perm_scores_nd(es_t)
        perm_c = _salt_perm_scores_nd(es_c)
        adv, adv_cal = {}, {}
        # salt_unaware: attacker minimizes the EXPECTED (mean) score; the
        # defender then applies the per-flow secret permutation.
        k_t = perm_t.mean(axis=2).argmin(axis=1)
        k_c = perm_c.mean(axis=2).argmin(axis=1)
        adv["mtd|salt_unaware"] = perm_t[rows, k_t, salt]
        adv_cal["mtd|salt_unaware"] = perm_c[rows_cb, k_c, salt_cb]
        adv["mtd|salt_known"] = perm_t.min(axis=(1, 2))
        adv_cal["mtd|salt_known"] = perm_c.min(axis=(1, 2))
        adv["og_v2_nomtd"] = (es_t.sum(axis=2) // 3).min(axis=1)
        adv_cal["og_v2_nomtd"] = (es_c.sum(axis=2) // 3).min(axis=1)
        for name, mdl in static.items():
            adv[name] = np.array(
                [min(mdl.predict_int(c) for c in row) for row in cands])
            adv_cal[name] = np.array(
                [min(mdl.predict_int(c) for c in row) for row in cal_cands])
        adv["tiny_mlp_int8"] = np.array(
            [min(mlp.predict_int(c) for c in row) for row in cands])
        adv_cal["tiny_mlp_int8"] = np.array(
            [min(mlp.predict_int(c) for c in row) for row in cal_cands])
        thr = {k: calibrate_tau(adv_cal[k], ones)[0] for k in adv}
        block = {"eps_frac": eps, "chaff_max": chaff,
                 "n_candidates": n_candidates, "models": {
                     "og_v2_gbdt_mtd": {
                         "weights": "24:13:13",
                         "salt_unaware": cell(
                             clean["og_v2_gbdt_mtd"]["salt_unaware"],
                             adv["mtd|salt_unaware"], thr["mtd|salt_unaware"]),
                         "salt_known": cell(
                             clean["og_v2_gbdt_mtd"]["salt_known"],
                             adv["mtd|salt_known"], thr["mtd|salt_known"])},
                     "og_v2_nomtd": cell(clean["og_v2_nomtd"],
                                         adv["og_v2_nomtd"],
                                         thr["og_v2_nomtd"]),
                     "tiny_mlp_int8": cell(clean["tiny_mlp_int8"],
                                           adv["tiny_mlp_int8"],
                                           thr["tiny_mlp_int8"])}}
        for name in static:
            block["models"][name] = cell(clean[name], adv[name], thr[name])
        out["B%d" % budget] = block
    return out
