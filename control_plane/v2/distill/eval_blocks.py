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
    xp = np.asarray(xp, dtype=np.int64).copy()
    xp[1] = min(max(xp[1], xp[2]), xp[3])
    xp[4] = max(0, xp[3] - xp[2])
    return xp


def perturb(x, eps_frac, chaff, rng):
    xp = np.asarray(x, dtype=np.int64).copy()
    for f in MUTABLE:
        span = max(1, int(abs(xp[f]) * eps_frac))
        xp[f] = max(0, xp[f] + rng.randint(-span, span))
    for f in (5, 6, 12):
        xp[f] += rng.randint(0, chaff + 1)
    return constrain(xp)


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


def flow_cascade(dte, scores, models):
    """Exact Phase 3-style causal cascade at the flow level."""
    from control_plane.v2.distill import evaluator as EV

    t05 = models["tier0_5"]
    t1 = models["tier1_eps05"]
    ka = t1.views["leaf_class"]
    mtd = scores["og_v2_gbdt_mtd"]
    t05s = scores["tier0_5"]
    t1s = scores["tier1_eps05"]
    decided = {}
    missed_avail = {}
    for uid, rows in _flow_rows_order(dte).items():
        y = max(int(dte["y"][i]) for _, i in rows)
        pred, at = 0, "tier05_short"
        for pkt, i in rows:  # causal order
            if pkt <= 3 and t05s[i] > t05.threshold:
                pred, at = 1, "tier05"
                break
        if at != "tier05":
            deep = [(pk, i) for pk, i in rows if pk >= 6]
            if not deep:
                first = rows[0][1]
                pred = 1 if t05s[first] > t05.threshold else 0
                at = "tier05_short"
            else:
                at = "tier2"
                for pkt, i in deep:
                    lc = ka.get(t1.leaf_index(dte["X"][i]), "ESCALATE")
                    if lc == "CLEAR_BENIGN" and pkt == 6:
                        at = "tier1_fastpass"
                        continue
                    if lc == "CLEAR_ATTACK":
                        pred, at = 1, "tier1_fastdrop"
                        break
                    if mtd[i] > 0:
                        pred, at = 1, "tier2"
        decided[uid] = (y, pred, at)
        if dte["fam"][rows[0][1]] == 1 and y == 1 and pred == 0:
            key = (EV.sub_name(dte, rows[0][1]), at)
            missed_avail[key] = missed_avail.get(key, 0) + 1
    ys = np.array([v[0] for v in decided.values()])
    ps = np.array([v[1] for v in decided.values()])
    tiers = {}
    for _, _, at in decided.values():
        tiers[at] = tiers.get(at, 0) + 1
    n = max(1, len(ys))
    tp = int(((ps == 1) & (ys == 1)).sum())
    fp = int(((ps == 1) & (ys == 0)).sum())
    fn = int(((ps == 0) & (ys == 1)).sum())
    score_vec = np.array([max(scores["og_v2_gbdt_mtd"][i]
                             for _, i in rows)
                          for rows in _flow_rows_order(dte).values()])
    short = np.array([len(rows) and max(pk for pk, _ in rows) <= 5
                      for rows in _flow_rows_order(dte).values()])
    per_fam = {}
    for fam in sorted(set(dte["fam"].tolist())):
        idx = [k for k, rows in enumerate(_flow_rows_order(dte).values())
               if dte["fam"][rows[0][1]] == fam]
        if idx:
            yy, pp = ys[idx], ps[idx]
            per_fam[str(fam)] = {
                "recall": round(float(pp[yy == 1].mean()) if (yy == 1).any()
                                else 0.0, 6),
                "n": int(len(idx))}
    return {
        "flows": int(n), "f1": round(2 * tp / max(1, 2 * tp + fp + fn), 6),
        "recall": round(tp / max(1, tp + fn), 6),
        "fpr": round(fp / max(1, fp + int(((ps == 0) & (ys == 0)).sum())), 6),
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
    }


def flow_cascade_vec(flow_hash, y, fam, stage, t05_score, t05_thr, t1_code,
                     mtd_score):
    """Vectorized flow-level cascade (np.argsort + reduceat, no dicts).

    t1_code per row: 0 = no Tier-1 decision, 1 = fast-pass, 2 = fast-drop.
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
    short_alarm = ((t05 > t05_thr) & (st <= 3)).astype(np.int8)
    has05 = np.maximum.reduceat(short_alarm, starts)
    has_fd = np.maximum.reduceat((code == 2).astype(np.int8), starts)
    has_t2 = np.maximum.reduceat(((code == 0) & (mtd > 0)).astype(np.int8),
                                 starts)
    has_fp = np.maximum.reduceat((code == 1).astype(np.int8), starts)
    max_stage = np.maximum.reduceat(st, starts)
    first05 = np.zeros(len(starts), dtype=np.int8)
    first05[(t05 > t05_thr)[starts].astype(bool)] = 1
    y_flow = np.maximum.reduceat(yy, starts)
    fam_flow = np.maximum.reduceat(ff, starts)
    short = max_stage <= 5
    pred = np.where(has05 == 1, 1,
                    np.where(has_fd == 1, 1,
                             np.where(has_t2 == 1, 1,
                                      np.where(short == 1, first05, 0))))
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


def modern_scorecard(dte, scores, models):
    """Hard-negative scorecard on og_modern_cia rows only."""
    from control_plane.v2.distill import evaluator as EV

    mask = EV.dataset_mask(dte, "og_modern_cia")
    if not mask.any():
        return {"skipped": "no og_modern_cia rows in the test split"}
    mtd = scores["og_v2_gbdt_mtd"]
    t05s = scores["tier0_5"]
    t05 = models["tier0_5"]

    def rows(prefix):
        return mask & EV.sub_mask_prefix(dte, prefix)

    def rate(m, idx):
        return round(float((m[idx] > 0).mean()), 6) if idx.any() else None

    def t05_rate(idx):
        return (round(float((t05s[idx] > t05.threshold).mean()), 6)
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
    return {
        "dns_tunnel_vs_cdn": {
            "tunnel_tier05_rate": t05_rate(rows("modern_atk_dns_tunnel")),
            "cdn_dns_tier05_fpr": t05_rate(rows("modern_benign_dns_cdn")),
            "normal_dns_tier05_fpr": t05_rate(rows("modern_benign_dns_normal")),
            "tunnel_e2e_rate": rate(mtd, rows("modern_atk_dns_tunnel")),
            "cdn_dns_e2e_fpr": rate(mtd, rows("modern_benign_dns_cdn"))},
        "bulk_exfil_vs_chunked_upload": {
            "exfil_e2e_rate": rate(mtd, rows("modern_atk_bulk_tls_exfil")),
            "chunked_upload_e2e_fpr": rate(mtd, rows("modern_benign_chunked"))},
        "portscan_regimes": {
            "stealth_recall": rate(mtd, rows("modern_atk_stealth")),
            "fast_recall": rate(mtd, rows("modern_atk_fast"))},
        "keepalive_survival": round(survived / max(1, len(keep_uid)), 4),
        "compound_and_modern_dos": {
            k: rate(mtd, rows("modern_atk_" + k)) for k in
            ("http2_rapid_reset", "slowloris", "rudy", "slowread",
             "https_c2_beacon", "keepalive_mimicry")},
    }


def eot_salt_aware(models, scores, dte, seed=7, max_rows=1500):
    """White-box EoT with salt-unaware vs salt-known MTD split."""
    rng = np.random.RandomState(seed)
    pos = np.where(dte["y"] == 1)[0][:max_rows]
    neg = np.where(dte["y"] == 0)[0][:max_rows]
    idx = np.concatenate([pos, neg])
    y = dte["y"][idx]
    if len(np.unique(y)) < 2:
        raise RuntimeError("EoT sample must contain both classes")
    X = dte["X"][idx]
    static = {"vanilla": models["vanilla"], "advtrain": models["advtrain"],
              "static_gbdt": models["static_gbdt"]}
    ex = [models["expert_%d" % k] for k in range(3)]
    mlp = models["tiny_mlp_int8"]
    out = {}
    for budget, eps, chaff in ((2, 0.15, 2), (4, 0.35, 6)):
        block = {"eps_frac": eps, "chaff_max": chaff, "models": {}}
        for name, mdl in static.items():
            clean = np.array([mdl.predict_int(x) for x in X])
            adv = []
            for x in X:
                cands = [perturb(x, eps, chaff, rng) for _ in range(5)]
                adv.append(min(mdl.predict_int(c) for c in cands))
            adv = np.array(adv)
            block["models"][name] = {
                "roc_auc_clean": _m(y, clean)["roc_auc"],
                "roc_auc_adv": _m(y, adv)["roc_auc"],
                "det_rate_clean": round(float((clean[y == 1] > 0).mean()), 6),
                "det_rate_adv": round(float((adv[y == 1] > 0).mean()), 6)}
        clean_ex = np.array([[e.predict_int(x) for e in ex] for x in X])
        mclean = (24 * clean_ex[:, 0] + 13 * clean_ex[:, 1]
                  + 13 * clean_ex[:, 2]) // 50
        su, sk = [], []
        for x in X:
            cands = [perturb(x, eps, chaff, rng) for _ in range(5)]
            best_su, best_sk = None, None
            for c in cands:
                es = [e.predict_int(c) for e in ex]
                salt_scores = [(24 * es[p] + 13 * es[(p + 1) % 3]
                                + 13 * es[(p + 2) % 3]) // 50 for p in range(3)]
                mean_s = sum(salt_scores) / 3.0
                min_s = min(salt_scores)
                best_su = mean_s if best_su is None else min(best_su, mean_s)
                best_sk = min_s if best_sk is None else min(best_sk, min_s)
            su.append(best_su)
            sk.append(best_sk)
        su, sk = np.array(su), np.array(sk)
        block["models"]["og_v2_gbdt_mtd"] = {
            "weights": "24:13:13",
            "roc_auc_clean": _m(y, mclean)["roc_auc"],
            "n_benign": int((y == 0).sum()), "n_attack": int((y == 1).sum()),
            "salt_unaware": {
                "roc_auc_adv": _m(y, su)["roc_auc"],
                "det_rate_adv": round(float((su[y == 1] > 0).mean()), 6)},
            "salt_known_oracle": {
                "roc_auc_adv": _m(y, sk)["roc_auc"],
                "det_rate_adv": round(float((sk[y == 1] > 0).mean()), 6)}}
        mc = np.array([mlp.predict_int(x) for x in X])
        ma = []
        for x in X:
            cands = [perturb(x, eps, chaff, rng) for _ in range(5)]
            ma.append(min(mlp.predict_int(c) for c in cands))
        ma = np.array(ma)
        block["models"]["tiny_mlp_int8"] = {
            "roc_auc_clean": _m(y, mc)["roc_auc"],
            "roc_auc_adv": _m(y, ma)["roc_auc"],
            "det_rate_adv": round(float((ma[y == 1] > 0).mean()), 6)}
        out["B%d" % budget] = block
    return out
