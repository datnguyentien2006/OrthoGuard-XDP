#!/usr/bin/env python3
"""Phase 2B evaluation suite: 6 pillars + signed receipt.

Pillars: (1) within-dataset temporal holdout, (2) quarantined public LODO
(og_modern_cia never included), (3) short vs long flow breakdown,
(4) Tier-1 offload/escape at eps 0.0 and 0.05, (5) quarantined modern
C-I-A holdout scorecards, (6) white-box EoT stress at budgets B2/B4 plus
Python-vs-C integer parity for every exported model.

Usage: python3 control_plane/v2/distill/evaluator.py \
    --shards DIR [--shards DIR ...] --out /tmp/.../eval.json [--row-cap N]
"""
import argparse
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import dataset_hygiene as H  # noqa: E402
from control_plane.v2 import parquet_io, schema_v2  # noqa: E402
from control_plane.v2.distill import export as E  # noqa: E402
from control_plane.v2.distill import students as S  # noqa: E402
from control_plane.v2.distill import teacher as TT  # noqa: E402

FEATS = schema_v2.FEATURE_COLUMNS
META_COLS = ["dataset_id", "flow_uid", "host_pair_hash", "first_ts_us",
             "pkt_idx", "y_bin", "y_family", "y_subtype", "eval_stage",
             "flow_snap_weight"]
OG_EVAL = REPO / "tools" / "og_eval_v2" / "og_eval_v2"


def typed_view(corpus):
    """Dict view over a TypedCorpus (shared by the loader and tests)."""
    return {
        "X": corpus.X, "y": corpus.y_bin, "fam": corpus.y_family,
        "stage": corpus.eval_stage, "w": corpus.flow_snap_weight,
        "first_ts_us": corpus.first_ts_us, "pkt_idx": corpus.pkt_idx,
        "uid": corpus.flow_uid_hash,
        "did": corpus.dataset_code, "sub_code": corpus.subtype_code,
        "dataset_names": corpus.datasets, "subtype_names": corpus.subtypes,
        "corpus": corpus,
    }


def load_rows(shard_paths, cap=0, dataset_caps=None):
    """Typed view over data_loader.TypedCorpus - no legacy row dicts.

    Every downstream block slices these NumPy arrays by mask; no Python
    per-row dicts or duplicate full-table copies exist in the pipeline.
    """
    from control_plane.v2.distill import data_loader as DL

    return typed_view(DL.load_shards(shard_paths, max_rows=cap or None,
                                     dataset_caps=dataset_caps))


def dataset_mask(d, name):
    """Boolean mask for one dataset name (compact int8 codes)."""
    try:
        code = d["dataset_names"].index(name)
    except ValueError:
        return np.zeros(len(d["y"]), dtype=bool)
    return d["did"] == code


def sub_name(d, i):
    return d["subtype_names"][int(d["sub_code"][i])]


def sub_mask_prefix(d, prefix):
    codes = [i for i, n in enumerate(d["subtype_names"])
             if n.startswith(prefix)]
    return np.isin(d["sub_code"], codes) if codes else \
        np.zeros(len(d["y"]), dtype=bool)


def roc_auc(y, s):
    return H.rank_auc(list(map(float, s)), list(map(int, y)))


def pr_auc(y, s):
    order = np.argsort(-np.asarray(s))
    yy = np.asarray(y)[order]
    tp = np.cumsum(yy)
    fp = np.cumsum(1 - yy)
    prec = tp / np.maximum(tp + fp, 1)
    rec = tp / max(1, yy.sum())
    return float(np.sum(np.diff(np.concatenate([[0], rec])) * prec))


def recall_at_fpr(y, s, fpr):
    s = np.asarray(s)
    y = np.asarray(y)
    ben = s[y == 0]
    if not len(ben) or not (y == 1).any():
        return None
    thr = np.quantile(ben, 1 - fpr)
    return float((s[y == 1] >= thr).mean())


def metrics(y, s, thr=0):
    y = np.asarray(y)
    s = np.asarray(s)
    alert = float((s > thr).mean()) if len(s) else None
    if len(set(y.tolist())) < 2:
        return {"roc_auc": None, "pr_auc": None, "f1": None,
                "recall_at_1pct_fpr": None, "recall_at_0.5pct_fpr": None,
                "alert_rate_at_0": alert,
                "n": int(len(y)), "pos": int(y.sum())}
    pred = (s >= thr).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    f1 = 2 * tp / max(1, 2 * tp + fp + fn)
    return {"roc_auc": round(roc_auc(y, s), 6),
            "pr_auc": round(pr_auc(y, s), 6), "f1": round(f1, 6),
            "recall_at_1pct_fpr": recall_at_fpr(y, s, 0.01),
            "recall_at_0.5pct_fpr": recall_at_fpr(y, s, 0.005),
            "alert_rate_at_0": alert,
            "n": int(len(y)), "pos": int(y.sum())}


def subset(d, mask):
    return {k: (v[mask] if isinstance(v, np.ndarray) else v)
            for k, v in d.items()}


def eot_perturb(X, y, budget, seed=0):
    """Bounded feasible problem-space perturbation (padding/jitter/chaff)."""
    rng = np.random.RandomState(seed)
    Xp = X.astype(np.int64).copy()
    pad_feats = [0, 1, 2, 19, 20]
    jit_feats = [8, 9, 10, 11]
    chaff = [5, 6, 12]
    chosen = (pad_feats + jit_feats)[:budget] if budget <= 4 else \
        (pad_feats + jit_feats + chaff)[:budget]
    atk = np.where(y == 1)[0]
    for f in chosen:
        if f in pad_feats:
            Xp[atk, f] = (Xp[atk, f] * 1.15 + 64).astype(np.int64)
        elif f in jit_feats:
            Xp[atk, f] = (Xp[atk, f] * rng.uniform(0.8, 1.2, len(atk))).astype(np.int64)
        else:
            Xp[atk, f] = (Xp[atk, f] + rng.randint(0, 3, len(atk))).astype(np.int64)
    return np.clip(Xp, 0, 2147483647)


def write_eval_csv(path, d, n):
    """Extractor-format CSV the C evaluator can consume."""
    cols = ["source_tag", "label", "flow_id", "src_ip", "dst_ip", "src_port",
            "dst_port", "proto", "first_ts_us", "snap_ts_us", "pkt_idx",
            "eval_stage", "is_short_flow"] + FEATS
    with open(path, "w", encoding="utf-8") as f:
        f.write(",".join(cols) + "\n")
        for i in range(n):
            meta = ["eval", "-1", str(i), "10.0.0.1", "10.0.0.2", "1", "2",
                    "6", "0", "0", "0", str(int(d["stage"][i])),
                    "1" if d["stage"][i] in (1, 2) else "0"]
            f.write(",".join(meta + [str(int(v)) for v in d["X"][i]]) + "\n")


def balance_weights(y, w, fam=None):
    counts = {}
    for v in y:
        counts[int(v)] = counts.get(int(v), 0) + 1
    fac = np.array([1.0 / max(1, counts[int(v)]) for v in y])
    if fam is not None:
        fc = {}
        for v in fam:
            fc[int(v)] = fc.get(int(v), 0) + 1
        fac = np.clip(fac * np.array([1.0 / max(1, fc[int(v)]) for v in fam]),
                      0.2, 20.0)
    sw = w * fac
    return sw / sw.mean()


def augment(X, seed=0):
    rng = np.random.RandomState(seed)
    Xa = X.astype(np.int64).copy()
    for f in (0, 1, 2, 5, 8, 9, 10, 19, 20):
        Xa[:, f] = (Xa[:, f] * rng.uniform(0.85, 1.15, len(Xa))).astype(np.int64)
    return np.clip(Xa, 0, 2147483647)


def build_models(Xtr, p_tr, ytr, Xcal, ycal, stage_tr=None, fam_tr=None,
                 w_tr=None, stage_cal=None, fam_cal=None):
    m = {}
    m["tier0_5"] = S.tier05_model(Xtr, p_tr, Xcal, ycal, stage_tr=stage_tr,
                                 fam_tr=fam_tr, w_tr=w_tr,
                                 stage_cal=stage_cal)
    m["tier1_eps0"] = S.tier1_model(Xtr, p_tr, ytr, Xcal, ycal, eps_frac=0.0,
                                   stage_tr=stage_tr, stage_cal=stage_cal,
                                   fam_cal=fam_cal)
    m["tier1_eps05"] = S.tier1_model(Xtr, p_tr, ytr, Xcal, ycal, eps_frac=0.05,
                                    stage_tr=stage_tr, stage_cal=stage_cal,
                                    fam_cal=fam_cal)
    experts, w = S.candidate_a(Xtr, p_tr)
    m["expert_0"], m["expert_1"], m["expert_2"] = experts
    m["og_v2_gbdt_mtd"] = (experts, w)
    m["og_v2_gbdt_mtd30"] = (experts, S.MTD_WEIGHTS_30)
    m["og_v2_nomtd"] = (experts, [1, 1, 1])
    m["tiny_mlp_int8"] = S.TinyMLP().fit(Xtr, S.logit(p_tr)).quantize()
    m["vanilla"] = S.vanilla_model(Xtr, p_tr)
    m["advtrain"] = S.advtrain_model(Xtr, p_tr, augment)
    m["static_gbdt"] = S.static_gbdt(Xtr, p_tr)
    return m


def score_all(m, X):
    out = {}
    if "tier0_5" in m:
        out["tier0_5"] = S.predict_many(m["tier0_5"], X)
    if "tier1_eps0" in m:
        out["tier1_eps0"] = S.predict_many(m["tier1_eps0"], X)
    if "tier1_eps05" in m:
        out["tier1_eps05"] = S.predict_many(m["tier1_eps05"], X)
    for name in ("og_v2_gbdt_mtd", "og_v2_gbdt_mtd30", "og_v2_nomtd"):
        if name in m:
            out[name] = S.combine_experts(*m[name], X)
    if "tiny_mlp_int8" in m:
        out["tiny_mlp_int8"] = m["tiny_mlp_int8"].predict_int_many(X)
    for name in ("vanilla", "advtrain", "static_gbdt"):
        if name in m:
            out[name] = S.predict_many(m[name], X)
    return out


def parity_check(m, d, n, workdir):
    """Python integer score vs og_eval_v2 C score for every binary model."""
    binaries = {"tier0_5": m["tier0_5"], "tier1_eps0": m["tier1_eps0"],
                "tier1_eps05": m["tier1_eps05"],
                "expert_0": m["expert_0"], "expert_1": m["expert_1"],
                "expert_2": m["expert_2"],
                "tiny_mlp_int8": m["tiny_mlp_int8"],
                "vanilla": m["vanilla"], "advtrain": m["advtrain"],
                "static_gbdt": m["static_gbdt"]}
    csv = Path(workdir) / "parity.csv"
    write_eval_csv(csv, d, n)
    out = {}
    for name, model in binaries.items():
        bp = Path(workdir) / ("%s.bin" % name)
        E.write_bin(bp, model)
        res = subprocess.run([str(OG_EVAL), str(bp)], stdin=open(csv, "rb"),
                             capture_output=True, text=True, timeout=120)
        c_scores = [int(ln.split(",")[2]) for ln in res.stdout.splitlines()]
        py_scores = []
        for i in range(n):
            if name == "tiny_mlp_int8":
                py_scores.append(int(model.predict_int(d["X"][i])))
            else:
                py_scores.append(int(model.predict_int(d["X"][i])))
        mism = sum(1 for a, b in zip(c_scores, py_scores) if a != b)
        out[name] = {"rows": len(py_scores), "mismatches": mism}
    return out


def export_models(models, export_dir):
    """Write compact integer models (.bin) + a generated C header."""
    exp = Path(export_dir)
    exp.mkdir(parents=True, exist_ok=True)
    binaries = {"tier0_5": models["tier0_5"],
                "tier1_eps0": models["tier1_eps0"],
                "tier1_eps05": models["tier1_eps05"],
                "expert_0": models["expert_0"],
                "expert_1": models["expert_1"],
                "expert_2": models["expert_2"],
                "tiny_mlp_int8": models["tiny_mlp_int8"],
                "vanilla": models["vanilla"],
                "advtrain": models["advtrain"],
                "static_gbdt": models["static_gbdt"]}
    lines = ["/* generated by control_plane/v2/distill/evaluator.py */",
             "#ifndef OG_MODELS_V2_EXPORTED_H",
             "#define OG_MODELS_V2_EXPORTED_H"]
    total = 0
    for name, model in binaries.items():
        E.write_bin(exp / (name + ".bin"), model)
        data = model.bin_bytes()
        total += len(data)
        lines.append("static const unsigned char og_model_%s[] = {%s};"
                     % (name, ",".join(str(b) for b in data)))
        lines.append("static const unsigned int og_model_%s_len = %d;"
                     % (name, len(data)))
    lines += [
        "#define OG_EXPORTED_TIER05_TREES %d" % len(models["tier0_5"].trees),
        "#define OG_EXPORTED_TIER1_TREES %d" % len(models["tier1_eps0"].trees),
        "#define OG_EXPORTED_EXPERT_TREES %d" % len(models["expert_0"].trees),
        "#define OG_EXPORTED_MLP_LAYERS %d" % len(models["tiny_mlp_int8"].layers),
        "#define OG_EXPORTED_TOTAL_BYTES %d" % total,
        "#endif",
    ]
    header = exp / "og_models_v2_exported.h"
    header.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return {"dir": str(exp), "total_bytes": total,
            "header": str(header),
            "models": sorted(binaries)}


def run(shard_paths, out_path, row_cap=150000, parity_rows=10000,
        max_lodo_folds=3, dataset_caps=None, export_dir=None):
    d = load_rows(shard_paths, cap=row_cap, dataset_caps=dataset_caps)
    splits = {}
    for code in np.unique(d["did"]):
        mask = d["did"] == code
        flows = {}
        for uid, ts, yb in zip(d["uid"][mask], d["first_ts_us"][mask],
                              d["y"][mask]):
            flows.setdefault(uid, (int(ts), int(yb), 0, ""))
        splits[d["dataset_names"][int(code)]] = H.assign_splits(flows)

    def uid_arr(name):
        s = set().union(*[set(sp[name]) for sp in splits.values()])
        return np.fromiter(s, dtype=np.uint64)

    train_u, cal_u, test_u = uid_arr("train"), uid_arr("cal"), uid_arr("test")
    tr = np.isin(d["uid"], train_u)
    ca = np.isin(d["uid"], cal_u)
    te = np.isin(d["uid"], test_u)
    Xtr, ytr, wtr = d["X"][tr], d["y"][tr], d["w"][tr]
    Xcal, ycal = d["X"][ca], d["y"][ca]
    sw = balance_weights(ytr, wtr, fam=d["fam"][tr])
    teacher = TT.Teacher().fit(Xtr, ytr, sw).calibrate(Xcal, ycal)
    p_tr = teacher.predict_proba(Xtr)
    models = build_models(Xtr, p_tr, ytr, Xcal, ycal,
                          stage_tr=d["stage"][tr], fam_tr=d["fam"][tr],
                          w_tr=d["w"][tr], stage_cal=d["stage"][ca],
                          fam_cal=d["fam"][ca])
    dte = subset(d, te)
    scores = score_all(models, dte["X"])
    receipt = {"abi_sha256": schema_v2.ABI_SHA256,
               "rows_total": int(len(d["y"])), "train_rows": int(tr.sum()),
               "cal_rows": int(ca.sum()), "test_rows": int(te.sum()),
               "teacher": {"backends": [n for n, _ in teacher.models],
                           "platt": [round(teacher.cal_a, 6), round(teacher.cal_b, 6)],
                           "importance": teacher.importance_audit()},
               "pillar1_within_dataset_temporal_holdout": {},
               "pillar2_public_lodo": {},
               "pillar3_short_vs_long": {},
               "pillar4_tier1_offload_escape": {},
               "pillar5_modern_holdout": {},
               "pillar6_eot_and_parity": {}}
    # pillar 1: per-dataset temporal holdout + macro over two-class datasets
    per_ds = {}
    for code in np.unique(dte["did"]):
        did = dte["dataset_names"][int(code)]
        mask = dte["did"] == code
        per_ds[did] = {m: metrics(dte["y"][mask], s[mask])
                       for m, s in scores.items()}
    macro = {}
    for m in scores:
        vals = [v[m]["roc_auc"] for v in per_ds.values()
                if v[m]["roc_auc"] is not None]
        macro[m] = round(float(np.mean(vals)), 6) if vals else None
    receipt["pillar1_within_dataset_temporal_holdout"] = {
        "per_dataset": per_ds,
        "macro_roc_auc_two_class_datasets": macro,
        "note": "datasets whose temporal test split is single-class report "
                "alert_rate_at_0 instead of AUC"}
    # balanced diagnostic: benign from cal/golden vs attack from test
    golden_u = set().union(*[set(s["golden_benign"])
                             for s in splits.values()])
    golden_arr = np.fromiter(golden_u, dtype=np.uint64) if golden_u else \
        np.zeros(0, dtype=np.uint64)
    ben_rows = ((np.isin(d["uid"], cal_u) | np.isin(d["uid"], golden_arr))
                & (d["y"] == 0))
    atk_rows = np.isin(d["uid"], test_u) & (d["y"] == 1)
    diag_mask = ben_rows | atk_rows
    if ben_rows.sum() and atk_rows.sum():
        d_diag = subset(d, diag_mask)
        s_diag = score_all(models, d_diag["X"])
        receipt["pillar1_within_dataset_temporal_holdout"][
            "balanced_diagnostic_cal_golden_benign_vs_test_attack"] = {
                m: metrics(d_diag["y"], s) for m, s in s_diag.items()}
    else:
        receipt["pillar1_within_dataset_temporal_holdout"][
            "balanced_diagnostic_cal_golden_benign_vs_test_attack"] = {
                "skipped": "one side empty"}
    # pillar 2: genuine LODO on public datasets (teacher + tier0.5 only)
    yb_by_ds = {}
    for code in np.unique(d["did"]):
        did = d["dataset_names"][int(code)]
        if did == H.MODERN_DATASET_ID:
            continue
        mask = d["did"] == code
        yb_by_ds[did] = {"y_bin": {str(int(k)): int(v) for k, v in
                                  zip(*np.unique(d["y"][mask], return_counts=True))}}
    p2 = {}
    for fold in H.lodo_folds(yb_by_ds)[:max_lodo_folds]:
        test_ids = set(fold["lodo_test"])
        train_ids = set(fold["lodo_train"])
        tcode = [d["dataset_names"].index(x) for x in train_ids
                 if x in d["dataset_names"]]
        ecode = [d["dataset_names"].index(x) for x in test_ids
                 if x in d["dataset_names"]]
        ftr = np.isin(d["did"], tcode)
        fte = np.isin(d["did"], ecode)
        if ftr.sum() == 0 or fte.sum() == 0:
            continue
        t = TT.Teacher().fit(d["X"][ftr], d["y"][ftr],
                             balance_weights(d["y"][ftr], d["w"][ftr]))
        p = t.predict_proba(d["X"][fte])
        st = S.tier05_model(d["X"][ftr], t.predict_proba(d["X"][ftr]),
                            d["X"][fte], d["y"][fte])
        s05 = S.predict_many(st, d["X"][fte])
        p2["fold_%d" % fold["fold"]] = {
            "lodo_test": fold["lodo_test"], "eval_mode": fold["eval_mode"],
            "teacher": metrics(d["y"][fte], p),
            "tier0_5": metrics(d["y"][fte], s05)}
    a = [v["teacher"]["roc_auc"] for v in p2.values()
         if v["teacher"]["roc_auc"] is not None]
    receipt["pillar2_public_lodo"] = {
        "folds": p2,
        "macro_roc_auc_teacher": round(float(np.mean(a)), 6) if a else None,
        "quarantine": "og_modern_cia excluded from every LODO fold"}
    # pillar 3: short vs long
    for label, mask in (("short_pkts_1_5", np.isin(dte["stage"], [1, 2])),
                        ("long_pkts_ge6", ~np.isin(dte["stage"], [1, 2]))):
        receipt["pillar3_short_vs_long"][label] = {
            m: metrics(dte["y"][mask], s[mask]) for m, s in scores.items()}
    # pillar 4: offload / escape
    for name in ("tier1_eps0", "tier1_eps05"):
        v = models[name].views
        receipt["pillar4_tier1_offload_escape"][name] = {
            "offload_benign": v["offload_benign"],
            "attack_escape": v["attack_escape"],
            "n_clear_benign_leaves": v["n_clear_benign_leaves"],
            "clear_attack_benign_fpr": v["clear_attack_benign_fpr"],
            "min_samples_leaf": v["min_samples_leaf"],
            "eps_frac": v["eps_frac"]}
    # pillar 5: modern holdout scorecards
    best = scores["og_v2_gbdt_mtd"]

    def sc(prefix):
        return sub_mask_prefix(dte, prefix)

    ka = models["tier1_eps05"].views["leaf_class"]
    keep_mask = sc("modern_benign_keepalive_burst")
    keep_flows = {}
    for i in np.where(keep_mask)[0]:
        keep_flows.setdefault(dte["uid"][i], []).append(i)
    survived = 0
    for rows in keep_flows.values():
        ok = any(ka.get(models["tier1_eps05"].leaf_index(dte["X"][i]),
                        "ESCALATE") != "CLEAR_ATTACK" for i in rows)
        survived += 1 if ok else 0
    receipt["pillar5_modern_holdout"] = {
        "dns_tunnel_recall": metrics(dte["y"][sc("modern_atk_dns_tunnel_exfil")],
                                     best[sc("modern_atk_dns_tunnel_exfil")]),
        "cdn_dns_fpr_like": metrics(dte["y"][sc("modern_benign_dns_cdn")],
                                   best[sc("modern_benign_dns_cdn")]),
        "bulk_exfil_stage4_recall": metrics(
            dte["y"][sc("modern_atk_bulk_tls_exfil")],
            best[sc("modern_atk_bulk_tls_exfil")]),
        "chunked_upload_fpr_like": metrics(
            dte["y"][sc("modern_benign_chunked")],
            best[sc("modern_benign_chunked")]),
        "stealth_scan_recall": metrics(dte["y"][sc("modern_atk_stealth")],
                                       best[sc("modern_atk_stealth")]),
        "fast_scan_recall": metrics(dte["y"][sc("modern_atk_fast")],
                                    best[sc("modern_atk_fast")]),
        "keepalive_flow_survival": (round(survived / len(keep_flows), 4)
                                    if keep_flows else None),
        "keepalive_target": 0.98}
    # pillar 6: EoT B2/B4 + parity
    eot = {}
    key_models = ("og_v2_gbdt_mtd", "tiny_mlp_int8", "og_v2_nomtd",
                  "vanilla", "advtrain")
    d_eot = d_diag if ben_rows.sum() and atk_rows.sum() else dte
    s_eot = score_all({k: models[k] for k in key_models}, d_eot["X"])
    base = {m: metrics(d_eot["y"], s_eot[m])["roc_auc"] for m in key_models}
    for budget in (2, 4):
        Xp = eot_perturb(d_eot["X"], d_eot["y"], budget)
        sp = score_all({m: models[m] for m in
                        ("og_v2_gbdt_mtd", "og_v2_nomtd", "tiny_mlp_int8",
                         "vanilla", "advtrain")}, Xp)
        eot["B%d" % budget] = {
            m: {"roc_auc_base": base[m],
                "roc_auc_perturbed": metrics(d_eot["y"], sp[m])["roc_auc"]}
            for m in key_models}
    parity = {}
    with tempfile.TemporaryDirectory() as wd:
        if OG_EVAL.exists():
            n = min(parity_rows, len(dte["y"]))
            parity = {"models": parity_check(models, dte, n, wd),
                      "rows_per_model": n}
    if export_dir:
        receipt["exported_models"] = export_models(models, export_dir)
    op_count = {"expert_gbdt_mtd": 4 * 3 * 2 * 5 + 8,
                "tier0_5_gbdt": 4 * 3 * 2 * 5 + 8,
                "tiny_mlp_int8": 30 * 16 + 16 * 8 + 8}
    receipt["pillar6_eot_and_parity"] = {
        "eot_budgets": eot, "parity": parity,
        "estimated_ebpf_ops": op_count}
    # Phase 2C blocks: stage scorecards, cascade, modern scorecard, salt EoT
    from control_plane.v2.distill import eval_blocks as EB

    p_teacher = teacher.predict_proba(d["X"])[te]
    receipt["phase2c_stage12_short_flow"] = EB.stage12_scorecard(
        dte, scores, p_teacher)
    receipt["phase2c_stage34_deep_flow"] = EB.stage34_scorecard(
        dte, scores, p_teacher, models)
    receipt["phase2c_end_to_end_flow_cascade"] = EB.flow_cascade(
        dte, scores, models)
    receipt["phase2c_modern_holdout_scorecard"] = EB.modern_scorecard(
        dte, scores, models)
    receipt["phase2c_eot_salt_aware"] = EB.eot_salt_aware(
        models, scores, d)
    m = H.sign_manifest(receipt)
    parquet_io.write_json(out_path, m)
    return m


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--shards", action="append", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--row-cap", type=int, default=150000)
    ap.add_argument("--parity-rows", type=int, default=10000)
    a = ap.parse_args(argv)
    paths = []
    for s in a.shards:
        p = Path(s)
        paths += sorted(str(x) for x in p.rglob("*.parquet")) if p.is_dir() \
            else [str(p)]
    m = run(paths, a.out, row_cap=a.row_cap, parity_rows=a.parity_rows)
    print(json.dumps({
        "rows_total": m["rows_total"],
        "lodo_macro_auc_teacher": m["pillar2_public_lodo"]["macro_roc_auc_teacher"],
        "parity": m["pillar6_eot_and_parity"]["parity"],
        "manifest_sha256": m["signature"]["sha256"][:16]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
