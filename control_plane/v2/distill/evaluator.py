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
        "uid": corpus.flow_uid_hash, "split": corpus.split_code,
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


# Benign og_modern_cia hard negatives: the traffic a false-positive-prone
# detector is most likely to alarm on. They are upweighted in every
# trainable student but EXCLUDED from the tau calibration set, which uses
# clean public cal benign only (the modern cohort has its own FPR card) -
# same rule as the tau block in run().
MODERN_HARD_NEG_PREFIXES = (
    "modern_benign_chunked",     # chunked upload
    "modern_benign_dns_cdn",      # high-entropy CDN DNS
    "modern_benign_keepalive",    # keepalive burst
    "modern_benign_compound",    # compound benign mix
    "compound",                 # compound-capture rows (benign only)
)


def modern_hard_negative_mask(d, heldout=False):
    """Benign og_modern_cia hard-negative row mask.

    The default selects the train_pool cohort (split train/cal) so it can
    drive hard-negative upweighting and tau calibration. ``heldout=True``
    selects the heldout_eval cohort and exists only for receipt reporting -
    training and calibration never consume it.
    """
    mask = np.zeros(len(d["y"]), dtype=bool)
    if H.MODERN_DATASET_ID not in d["dataset_names"]:
        return mask
    from control_plane.v2.distill.data_loader import SPLIT_TEST

    split = np.asarray(d["split"])
    base = (dataset_mask(d, H.MODERN_DATASET_ID)
            & (np.asarray(d["y"]) == 0)
            & ((split == SPLIT_TEST) if heldout else (split != SPLIT_TEST)))
    for pre in MODERN_HARD_NEG_PREFIXES:
        mask |= base & sub_mask_prefix(d, pre)
    return mask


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


def pair_balance_weights(did, fam):
    """Inverse-frequency weights over (dataset_code, y_family) cells."""
    counts = {}
    for a, b in zip(did, fam):
        k = (int(a), int(b))
        counts[k] = counts.get(k, 0) + 1
    w = np.array([1.0 / max(1, counts[(int(a), int(b))])
                  for a, b in zip(did, fam)], dtype=np.float64)
    return w / max(1e-9, w.mean())


def build_models(Xtr, p_tr, ytr, Xcal, ycal, stage_tr=None, fam_tr=None,
                 w_tr=None, stage_cal=None, fam_cal=None, did_tr=None,
                 did_cal=None, quarantine_code=None, hard_neg_tr=None,
                 hard_neg_cal=None, modern_tr=None, modern_scen_tr=None,
                 modern_share=None, modern_cal=None):
    m = {}
    # family-balanced weights (measured: adding y_bin balance collapses the
    # Tier-0.5 precision/recall operating point)
    m["tier0_5"] = S.tier05_model(Xtr, p_tr, Xcal, ycal, stage_tr=stage_tr,
                                 fam_tr=fam_tr, w_tr=w_tr,
                                 stage_cal=stage_cal,
                                 hard_neg_mask=hard_neg_tr,
                                 hard_neg_cal=hard_neg_cal,
                                 modern_mask=modern_tr,
                                 modern_scenario=modern_scen_tr,
                                 modern_share=modern_share,
                                 modern_cal=modern_cal)
    # Tier-1 is the public-cohort inline fast path: it is trained and
    # calibrated on the quarantined public cohort with a hard-label target,
    # so the modern C-I-A track (its own holdout) cannot shift its
    # admission. Teacher soft targets stay for every other student.
    if quarantine_code is not None and did_tr is not None:
        ktr = did_tr != quarantine_code
        kca = (did_cal != quarantine_code) if did_cal is not None \
            else np.ones(len(ycal), dtype=bool)
    else:
        ktr = np.ones(len(ytr), dtype=bool)
        kca = np.ones(len(ycal), dtype=bool)
    p_t1 = np.clip(0.05 + 0.9 * np.asarray(ytr, dtype=np.float64),
                   1e-6, 1.0 - 1e-6)
    Xt1, pt1, yt1 = Xtr[ktr], p_t1[ktr], ytr[ktr]
    st1 = stage_tr[ktr] if stage_tr is not None else None
    Xc1 = Xcal[kca] if len(Xcal) else Xcal
    yc1 = ycal[kca]
    sc1 = stage_cal[kca] if stage_cal is not None else None
    fc1 = fam_cal[kca] if fam_cal is not None else None
    m["tier1_eps0"] = S.tier1_model(Xt1, pt1, yt1, Xc1, yc1, eps_frac=0.0,
                                   stage_tr=st1, stage_cal=sc1,
                                   fam_cal=fc1)
    m["tier1_eps05"] = S.tier1_model(Xt1, pt1, yt1, Xc1, yc1, eps_frac=0.05,
                                    stage_tr=st1, stage_cal=sc1,
                                    fam_cal=fc1)
    experts, w = S.candidate_a(Xtr, p_tr, adv_distill=True,
                               hard_neg_mask=hard_neg_tr,
                               modern_mask=modern_tr,
                               modern_scenario=modern_scen_tr,
                               modern_share=modern_share)
    m["expert_0"], m["expert_1"], m["expert_2"] = experts
    m["og_v2_gbdt_mtd"] = (experts, w)
    m["og_v2_gbdt_mtd30"] = (experts, S.MTD_WEIGHTS_30)
    m["og_v2_nomtd"] = (experts, [1, 1, 1])
    if did_tr is not None:
        mlp_w = pair_balance_weights(did_tr, fam_tr if fam_tr is not None
                                     else np.zeros(len(ytr), dtype=np.int8))
    else:
        mlp_w = None
    if hard_neg_tr is not None and np.asarray(hard_neg_tr, dtype=bool).any():
        mlp_w = (np.ones(len(ytr), dtype=np.float64) if mlp_w is None
                 else np.asarray(mlp_w, dtype=np.float64).copy())
        mlp_w[np.asarray(hard_neg_tr, dtype=bool)] *= S.MODERN_HN_UPWEIGHT
    if modern_tr is not None and np.asarray(modern_tr, dtype=bool).any():
        mlp_w = (np.ones(len(ytr), dtype=np.float64) if mlp_w is None
                 else np.asarray(mlp_w, dtype=np.float64).copy())
        mlp_w = S.modern_cohort_weights(
            np.asarray(modern_tr, dtype=bool), modern_scen_tr, base=mlp_w,
            target_share=modern_share)
    tiny = S.TinyMLP().fit(Xtr, p_tr, sample_weight=mlp_w)
    m["tiny_mlp_float"] = tiny  # float reference for the int8 diagnostic
    m["tiny_mlp_int8"] = tiny.quantize()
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


def parity_check(m, d, n, workdir, csv_keep=None):
    """Python integer score vs og_eval_v2 C score for every binary model.

    A C evaluator that exits non-zero or emits fewer rows than requested is
    a hard failure - never a vacuous 0-mismatch PASS from zipping two lists
    of different lengths.
    """
    binaries = {"tier0_5": m["tier0_5"], "tier1_eps0": m["tier1_eps0"],
                "tier1_eps05": m["tier1_eps05"],
                "expert_0": m["expert_0"], "expert_1": m["expert_1"],
                "expert_2": m["expert_2"],
                "tiny_mlp_int8": m["tiny_mlp_int8"],
                "vanilla": m["vanilla"], "advtrain": m["advtrain"],
                "static_gbdt": m["static_gbdt"]}
    csv = Path(workdir) / "parity.csv"
    write_eval_csv(csv, d, n)
    if csv_keep:
        Path(csv_keep).write_bytes(csv.read_bytes())
    out = {}
    for name, model in binaries.items():
        bp = Path(workdir) / ("%s.bin" % name)
        E.write_bin(bp, model)
        with open(csv, "rb") as fh:
            res = subprocess.run([str(OG_EVAL), str(bp)], stdin=fh,
                                 capture_output=True, text=True, timeout=120)
        c_scores = [int(ln.split(",")[2]) for ln in res.stdout.splitlines()]
        py_scores = [int(model.predict_int(d["X"][i])) for i in range(n)]
        if res.returncode != 0 or len(c_scores) != n:
            raise RuntimeError(
                "og_eval_v2 failed for %s: rc=%d c_rows=%d expected=%d %s"
                % (name, res.returncode, len(c_scores), n,
                   res.stderr[-300:]))
        mism = sum(1 for a, b in zip(c_scores, py_scores) if a != b)
        out[name] = {"rows": len(py_scores), "mismatches": mism}
    return out


def export_models(models, export_dir, thresholds, header_path=None):
    """Write compact integer models (.bin), their specs, and a C header.

    The OGM2 .bin container stores weights only; og_models_v2_specs.json
    (export.write_specs) carries each model's threshold and views - the
    Tier-1 leaf classes in particular - so a frozen replay can reattach
    them instead of re-deriving an offload of 0.0.

    ``thresholds`` is required and holds the deployed operating points
    (``tau_05`` Tier-0.5, ``tau_2_gbdt`` Tier-2 GBDT head, ``tau_2_mlp``
    Tier-2 TinyMLP head); they are emitted as OG_EXPORTED_TAU_* macros so
    the C bundle cannot silently drift from the calibrated values.

    The header also carries the Tier-1 leaf-class sidecar
    ``og_exported_tier1_leaf_class[64]`` (node-indexed codes built from the
    tier1_eps05 views ``leaf_class``: 0=ESCALATE default, 1=CLEAR_BENIGN,
    2=CLEAR_ATTACK; unknown/missing nodes are 0). It is a sidecar, not a
    model payload: it is NOT counted in ``OG_EXPORTED_TOTAL_BYTES`` (which
    totals the OGM2 .bin arrays only).
    """
    exp = Path(export_dir)
    exp.mkdir(parents=True, exist_ok=True)
    # One export must not contradict itself: the header macros and the
    # specs thresholds are written from the same operating point.
    assert int(models["tier0_5"].threshold) == int(thresholds["tau_05"]), (
        "tier0_5 threshold %s != header tau_05 %s"
        % (models["tier0_5"].threshold, thresholds["tau_05"]))
    assert int(models["tiny_mlp_int8"].threshold) == \
        int(thresholds["tau_2_mlp"]), (
            "tiny_mlp threshold %s != header tau_2_mlp %s"
            % (models["tiny_mlp_int8"].threshold, thresholds["tau_2_mlp"]))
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
    # Tier-1 leaf-class sidecar (NOT counted in OG_EXPORTED_TOTAL_BYTES,
    # which totals the OGM2 .bin payloads above only): node-indexed
    # [64], 0=ESCALATE default, 1=CLEAR_BENIGN, 2=CLEAR_ATTACK, taken from
    # the tier1_eps05 views leaf_class (int keys live, str keys from a
    # JSON specs round-trip both accepted; unknown codes collapse to 0).
    _t1_views = getattr(models["tier1_eps05"], "views", None) or {}
    _leaf_class = _t1_views.get("leaf_class") or {}
    _leaf_codes = {"ESCALATE": 0, "CLEAR_BENIGN": 1, "CLEAR_ATTACK": 2}
    _sidecar = []
    for _node in range(64):
        _cls = _leaf_class.get(_node, _leaf_class.get(str(_node)))
        _sidecar.append(str(_leaf_codes.get(str(_cls), 0))
                        if _cls is not None else "0")
    lines.append(
        "static const unsigned char og_exported_tier1_leaf_class[64] = "
        "{%s};" % ",".join(_sidecar))
    lines += [
        "#define OG_EXPORTED_TAU_05 %d" % int(thresholds["tau_05"]),
        "#define OG_EXPORTED_TAU_2_GBDT %d" % int(thresholds["tau_2_gbdt"]),
        "#define OG_EXPORTED_TAU_2_MLP %d" % int(thresholds["tau_2_mlp"]),
        "#define OG_EXPORTED_TIER05_TREES %d" % len(models["tier0_5"].trees),
        "#define OG_EXPORTED_TIER1_TREES %d" % len(models["tier1_eps0"].trees),
        "#define OG_EXPORTED_EXPERT_TREES %d" % len(models["expert_0"].trees),
        "#define OG_EXPORTED_MLP_LAYERS %d" % len(models["tiny_mlp_int8"].layers),
        "#define OG_EXPORTED_TOTAL_BYTES %d" % total,
        "#endif",
    ]
    header = Path(header_path) if header_path else exp / "og_models_v2_exported.h"
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    specs = exp / "og_models_v2_specs.json"
    E.write_specs(specs, list(binaries.values()))
    return {"dir": str(exp), "total_bytes": total,
            "header": str(header), "specs": str(specs),
            "models": sorted(binaries)}


def run(shard_paths, out_path, row_cap=150000, parity_rows=10000,
        max_lodo_folds=0, dataset_caps=None, export_dir=None):
    d = load_rows(shard_paths, cap=row_cap, dataset_caps=dataset_caps)
    splits = {}
    modern_routing = None
    for code in np.unique(d["did"]):
        name = d["dataset_names"][int(code)]
        mask = d["did"] == code
        if name == H.MODERN_DATASET_ID:
            # Filename split-role routing: *train_pool* -> train/cal (80/20
            # by flow hash), *heldout_eval* -> test. NEVER temporal slicing
            # for the modern C-I-A track (prevents heldout seed leakage).
            uid = d["uid"][mask]
            sc = d["split"][mask]
            sets = {"train": set(uid[sc == 0].tolist()),
                    "cal": set(uid[sc == 1].tolist()),
                    "test": set(uid[sc == 3].tolist())}
            unrouted = set(uid[~np.isin(sc, (0, 1, 3))].tolist())
            sets["train"] |= unrouted
            overlap = {"%s__%s" % (a, b): len(sets[a] & sets[b])
                       for a, b in (("train", "cal"), ("train", "test"),
                                    ("cal", "test"))}
            if any(overlap.values()):
                raise RuntimeError("modern split overlap %s" % overlap)
            splits[name] = {"train": sorted(sets["train"]),
                            "cal": sorted(sets["cal"]),
                            "test": sorted(sets["test"]),
                            "golden_benign": []}
            modern_routing = {
                "dataset_id": name,
                "policy": "shard filename role: *train_pool* -> train/cal "
                          "80/20 by flow hash; *heldout_eval* -> test "
                          "(stress_holdout only)",
                "train_pool_train_flows": len(sets["train"]),
                "train_pool_cal_flows": len(sets["cal"]),
                "heldout_eval_test_flows": len(sets["test"]),
                "unrouted_flows_sent_to_train": len(unrouted),
                "split_flow_overlap": overlap,
                "seed_overlap_train_test": overlap["train__test"]}
            continue
        flows = {}
        for uid, ts, yb in zip(d["uid"][mask], d["first_ts_us"][mask],
                              d["y"][mask]):
            flows.setdefault(uid, (int(ts), int(yb), 0, ""))
        splits[name] = H.assign_splits(flows)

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
    # Modern cohort (train_pool only, benign hard negatives AND attacks):
    # the masks drive the Tier-0.5/MTD/TinyMLP weighting, while the tau set
    # EXCLUDES the cohort (its benign FPR is reported separately).
    # heldout_eval is split 3 and is never used by any student.
    modern_hn = modern_hard_negative_mask(d)
    modern_hn_heldout = modern_hard_negative_mask(d, heldout=True)
    # Whole modern cohort (benign AND attacks), train_pool only: heldout_eval
    # is split 3 and can never enter the weighting or the tau set.
    modern_code = (d["dataset_names"].index(H.MODERN_DATASET_ID)
                   if H.MODERN_DATASET_ID in d["dataset_names"] else -1)
    modern_pool = ((d["did"] == modern_code) & (d["split"] != 3)
                   if modern_code >= 0
                   else np.zeros(len(d["y"]), dtype=bool))
    models = build_models(Xtr, p_tr, ytr, Xcal, ycal,
                          stage_tr=d["stage"][tr], fam_tr=d["fam"][tr],
                          w_tr=d["w"][tr], stage_cal=d["stage"][ca],
                          fam_cal=d["fam"][ca], did_tr=d["did"][tr],
                          did_cal=d["did"][ca],
                          quarantine_code=(d["dataset_names"].index(
                              H.MODERN_DATASET_ID)
                              if H.MODERN_DATASET_ID in d["dataset_names"]
                              else None),
                          hard_neg_tr=modern_hn[tr],
                          hard_neg_cal=modern_hn[ca],
                          modern_tr=modern_pool[tr],
                          modern_scen_tr=d["sub_code"][tr],
                          modern_share=None,
                          modern_cal=modern_pool[ca])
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
               "pillar6_eot_and_parity": {},
               "modern_hard_negative_upweight": {
                   "prefixes": list(MODERN_HARD_NEG_PREFIXES),
                   "upweight": S.MODERN_HN_UPWEIGHT,
                   "students": ["tier0_5", "expert_0", "expert_1",
                                "expert_2", "tiny_mlp_int8"],
                   "train_rows": int((modern_hn & tr).sum()),
                   "cal_hard_neg_rows": int((modern_hn & ca).sum()),
                   "cal_rows_excluded_from_tau": int(
                       (modern_pool & ca).sum()),
                   "heldout_eval_rows_never_used": int(
                       modern_hn_heldout.sum()),
                   "tau_calibration": "clean public cal quantiles: "
                                      "og_modern_cia excluded (never "
                                      "heldout_eval); modern benign FPR is "
                                      "reported separately by the modern "
                                      "scorecard"}}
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
    mawi_code = (d["dataset_names"].index("mawi_benign")
                 if "mawi_benign" in d["dataset_names"] else -1)
    mawi_train70 = np.zeros(0, dtype=np.uint64)
    mawi_test30 = np.zeros(0, dtype=np.uint64)
    if mawi_code >= 0:
        # strict time-disjoint 70/30 mawi split by first_ts_us (per flow)
        fm = d["did"] == mawi_code
        fts = {}
        for u, ts in zip(d["uid"][fm], d["first_ts_us"][fm]):
            fts.setdefault(int(u), int(ts))
        ordered = sorted(fts.items(), key=lambda kv: (kv[1], kv[0]))
        n70 = int(len(ordered) * 0.7)
        mawi_train70 = np.array([u for u, _ in ordered[:n70]], dtype=np.uint64)
        mawi_test30 = np.array([u for u, _ in ordered[n70:]], dtype=np.uint64)
        if set(mawi_train70.tolist()) & set(mawi_test30.tolist()):
            raise RuntimeError("mawi 70/30 split overlaps")
    folds = H.lodo_folds(yb_by_ds)
    if max_lodo_folds:
        folds = folds[:max_lodo_folds]
    p2 = {}
    for fold in folds:
        held_ids = [x for x in fold["lodo_test"] if x != "mawi_benign"]
        train_ids = set(fold["lodo_train"])
        tcode = [d["dataset_names"].index(x) for x in train_ids
                 if x in d["dataset_names"]]
        ecode = [d["dataset_names"].index(x) for x in held_ids
                 if x in d["dataset_names"]]
        ftr = np.isin(d["did"], tcode)
        fte = np.isin(d["did"], ecode)
        paired = None
        n_native_ben = int((fte & (d["y"] == 0)
                           & (d["did"] != mawi_code)).sum())
        if n_native_ben < 200 and mawi_code >= 0 and len(mawi_test30):
            fm = d["did"] == mawi_code
            ftr = (ftr & ~fm) | np.isin(d["uid"], mawi_train70)
            fte = (fte & ~fm) | np.isin(d["uid"], mawi_test30)
            paired = {"dataset_id": "mawi_benign",
                      "policy": "last 30% of flows by first_ts_us held out; "
                                "first 70% in lodo_train",
                      "native_test_benign": n_native_ben,
                      "mawi_train_flows": int(len(mawi_train70)),
                      "mawi_test_flows": int(len(mawi_test30)),
                      "flow_overlap_train_test": 0}
        u_tr = set(d["uid"][ftr].tolist())
        u_te = set(d["uid"][fte].tolist())
        if u_tr & u_te:
            raise RuntimeError("LODO fold %d train/test flow overlap %d"
                               % (fold["fold"], len(u_tr & u_te)))
        if ftr.sum() == 0 or fte.sum() == 0:
            p2["fold_%d" % fold["fold"]] = {
                "lodo_test": held_ids, "eval_mode": fold["eval_mode"],
                "skipped": "empty side"}
            continue
        y_f, w_f = d["y"][ftr], d["w"][ftr]
        t = TT.Teacher().fit(d["X"][ftr], y_f, balance_weights(y_f, w_f))
        p = t.predict_proba(d["X"][fte])
        st = S.tier05_model(d["X"][ftr], t.predict_proba(d["X"][ftr]),
                            d["X"][fte], d["y"][fte])
        s05 = S.predict_many(st, d["X"][fte])
        y_te = d["y"][fte]
        entry = {"lodo_test": held_ids, "eval_mode": fold["eval_mode"],
                 "n_benign_test": int((y_te == 0).sum()),
                 "n_attack_test": int((y_te == 1).sum()),
                 "mawi_pairing": paired}
        for name, s in (("teacher", p), ("tier0_5", s05)):
            mm = metrics(y_te, s)
            ben = np.asarray(s)[y_te == 0]
            if len(ben):
                thr = float(np.quantile(ben, 0.985))
                mm["operating_threshold_1.5pct_fpr"] = round(thr, 6)
                mm["fpr_at_operating_point"] = round(
                    float((ben >= thr).mean()), 6)
                mm["recall_at_operating_point"] = round(
                    float((np.asarray(s)[y_te == 1] >= thr).mean())
                    if (y_te == 1).any() else 0.0, 6)
            else:
                mm["operating_threshold_1.5pct_fpr"] = None
                mm["fpr_at_operating_point"] = None
                mm["recall_at_operating_point"] = None
            entry[name] = mm
        p2["fold_%d" % fold["fold"]] = entry

    def macro(key, field="roc_auc"):
        vals = [v[key][field] for v in p2.values()
                if key in v and v[key].get(field) is not None]
        return round(float(np.mean(vals)), 6) if vals else None

    nonnull = sum(1 for v in p2.values()
                  if v.get("teacher", {}).get("roc_auc") is not None
                  and v.get("teacher", {}).get("pr_auc") is not None
                  and v.get("teacher", {}).get("recall_at_operating_point")
                  is not None
                  and v.get("teacher", {}).get("fpr_at_operating_point")
                  is not None)
    receipt["pillar2_public_lodo"] = {
        "folds": p2,
        "n_folds": len(p2),
        "n_folds_nonnull": nonnull,
        "macro_roc_auc_teacher": macro("teacher"),
        "macro_pr_auc_teacher": macro("teacher", "pr_auc"),
        "macro_recall_at_operating_point_teacher": macro(
            "teacher", "recall_at_operating_point"),
        "macro_roc_auc_tier0_5": macro("tier0_5"),
        "mawi_time_disjoint_split": {
            "dataset_id": "mawi_benign", "train_frac": 0.7,
            "eval_frac": 0.3,
            "policy": "first 70% of flows by first_ts_us in lodo_train, "
                      "last 30% held out for folds with < 200 native test "
                      "benign flows",
            "flow_overlap_train_test": 0},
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
    # Phase 2C blocks: balanced EoT, cascade operating curve, modern card
    from control_plane.v2.distill import eval_blocks as EB

    dcal = subset(d, ca)
    scores_cal = score_all(models, dcal["X"])
    eot_tagged, eot_meta = EB.balanced_eot_sample(dcal, dte)
    d_eot = EB.eot_sample_arrays(dcal, dte, eot_tagged)
    key_models = ("og_v2_gbdt_mtd", "og_v2_gbdt_mtd30", "og_v2_nomtd",
                  "static_gbdt", "vanilla", "advtrain", "tiny_mlp_int8")
    s_eot = score_all({k: models[k] for k in key_models}, d_eot["X"])
    eot = {"sample": eot_meta, "budgets": {}}
    base = {k: metrics(d_eot["y"], s_eot[k])["roc_auc"] for k in key_models}
    for budget in (2, 4):
        Xp = eot_perturb(d_eot["X"], d_eot["y"], budget)
        sp = score_all({k: models[k] for k in key_models}, Xp)
        eot["budgets"]["B%d" % budget] = {
            k: {"roc_auc_base": base[k],
                "roc_auc_perturbed": metrics(d_eot["y"], sp[k])["roc_auc"]}
            for k in key_models}
    parity = {}
    with tempfile.TemporaryDirectory() as wd:
        if OG_EVAL.exists():
            n = min(parity_rows, len(dte["y"]))
            parity = {"models": parity_check(
                          models, dte, n, wd,
                          csv_keep=Path(out_path).parent / "parity_rows.csv"),
                      "rows_per_model": n,
                      "c_evaluator": str(OG_EVAL)}
    op_count = {"expert_gbdt_mtd": 4 * 3 * 2 * 5 + 8,
                "tier0_5_gbdt": 4 * 3 * 2 * 5 + 8,
                "tiny_mlp_int8": 30 * 16 + 16 * 8 + 8}
    p_teacher = teacher.predict_proba(d["X"])[te]
    receipt["phase2c_stage12_short_flow"] = EB.stage12_scorecard(
        dte, scores, p_teacher)
    receipt["phase2c_stage34_deep_flow"] = EB.stage34_scorecard(
        dte, scores, p_teacher, models)
    # tau calibration on CLEAN public cal benign only: the modern cohort is
    # excluded so a hard-negative outlier can never yank tau (its FPR is
    # reported separately by the modern scorecard).
    hn_ca = modern_hn[ca]
    mod_ca = modern_pool[ca]
    ben34 = ((np.asarray(dcal["y"]) == 0) & ~mod_ca
             & (np.isin(dcal["stage"], (3, 4)) | hn_ca))
    if int(ben34.sum()) < 20:
        ben34 = (np.asarray(dcal["y"]) == 0) & ~mod_ca
    ben12 = ((np.asarray(dcal["y"]) == 0) & ~mod_ca
             & (np.isin(dcal["stage"], (1, 2)) | hn_ca))
    if int(ben12.sum()) < 20:
        ben12 = (np.asarray(dcal["y"]) == 0) & ~mod_ca
    tau2, tau2_fpr = S.calibrate_tau(scores_cal["og_v2_gbdt_mtd"], ben34)
    # Tier-2 TinyMLP operating point: same clean stage-3/4 benign cohort and
    # target FPR as the GBDT head - the MLP is the alternative Tier-2 scorer
    # (flow_operating_curve calibrates it the same way).
    tau2_mlp, _ = S.calibrate_tau(scores_cal["tiny_mlp_int8"], ben34)
    # The header macro and the specs entry for the same export must agree:
    # write the calibrated operating point onto the model before exporting.
    models["tiny_mlp_int8"].threshold = tau2_mlp
    tau_sum, sum_scale, tau_sum_fpr = EB.fused_threshold(
        scores_cal, "og_v2_gbdt_mtd", ben12, S.TARGET_FPR)
    tau_tie = EB.tie_threshold(scores_cal, "og_v2_gbdt_mtd", ben12,
                               models["tier0_5"].threshold, S.TARGET_FPR)
    cascade = EB.flow_cascade(dte, scores, models, mtd_thr=tau2,
                              mtd_thr_short=tau2, sum_thr=tau_sum,
                              sum_scale=sum_scale, tie_thr=tau_tie)
    cascade["tau_2_calibration"] = {
        "tau_2": tau2, "target_fpr": S.TARGET_FPR,
        "cal_fpr_at_tau": tau2_fpr,
        "n_cal_benign_stage34": int(ben34.sum()),
        "tau_sum": tau_sum, "tau_sum_cal_fpr": tau_sum_fpr,
        "sum_scale": [round(v, 6) for v in sum_scale],
        "tau_tie": tau_tie,
        "n_cal_benign_stage12": int(ben12.sum())}
    if export_dir:
        receipt["exported_models"] = export_models(
            models, export_dir,
            {"tau_05": models["tier0_5"].threshold,
             "tau_2_gbdt": tau2, "tau_2_mlp": tau2_mlp})
    receipt["phase2c_end_to_end_flow_cascade"] = cascade
    receipt["phase2c_fpr_operating_curve"] = EB.flow_operating_curve(
        dcal, dte, scores_cal, scores, models)
    receipt["phase2c_modern_split_routing"] = modern_routing or {
        "skipped": "og_modern_cia absent"}
    receipt["phase2c_modern_holdout_scorecard"] = EB.modern_scorecard(
        dte, scores, models)
    salt = EB.eot_salt_aware(models, dcal, dte)
    receipt["phase2c_eot_salt_aware"] = salt
    # TinyMLP float32-vs-int8 quantization diagnostic (per-dataset + balanced)
    mlp_f = models.get("tiny_mlp_float")
    diag = {}
    if mlp_f is not None:
        def _diag_cell(Xc, yc):
            if not len(yc) or len(np.unique(yc)) < 2:
                return {"n": int(len(yc)), "skipped": "single-class"}
            sf = mlp_f.predict(Xc)
            si = models["tiny_mlp_int8"].predict_int_many(Xc)
            af, ai = roc_auc(yc, sf), roc_auc(yc, si)
            acts = mlp_f._forward(mlp_f._transform(Xc))
            return {"n": int(len(yc)), "pos": int(np.sum(yc)),
                    "float32_auc": round(af, 6), "int8_auc": round(ai, 6),
                    "abs_auc_delta": round(abs(af - ai), 6),
                    "hidden_act_bounds": [
                        {"layer": i, "min": round(float(a.min()), 4),
                         "max": round(float(a.max()), 4)}
                        for i, a in enumerate(acts[1:])],
                    "int32_acc_bounds": mlp_f.activation_bounds(
                        Xc[:min(2000, len(Xc))])}
        dm = dataset_mask(dte, "kaggle_dos_pcaps")
        diag["kaggle_dos_pcaps"] = _diag_cell(dte["X"][dm], dte["y"][dm])
        if ben_rows.sum() and atk_rows.sum():
            diag["balanced_diagnostic"] = _diag_cell(d_diag["X"], d_diag["y"])
        diag["input_norm"] = {
            "mean_q4_min": int(min(mlp_f._mean_q4)),
            "mean_q4_max": int(max(mlp_f._mean_q4)),
            "inv_std_q8_min": int(min(mlp_f._inv_std_q8)),
            "inv_std_q8_max": int(max(mlp_f._inv_std_q8))}
    receipt["phase2c_tinymlp_quant_diagnostic"] = diag
    receipt["pillar6_eot_and_parity"] = {
        "eot_budgets": salt, "eot_sample": salt.get("sample"),
        "eot_budgets_naive": eot, "parity": parity,
        "estimated_ebpf_ops": op_count}
    receipt["quality_gates"] = _quality_gates(receipt, parity, diag)
    m = H.sign_manifest(receipt)
    parquet_io.write_json(out_path, m)
    return m


def _count_none(obj):
    if isinstance(obj, dict):
        return sum(_count_none(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(_count_none(v) for v in obj)
    return 1 if obj is None else 0


def _quality_gates(receipt, parity, diag):
    """The 6 smoke/quality gates, evaluated from the receipt itself."""
    def gate(ok, **vals):
        return dict(vals, verdict="PASS" if ok else "FAIL")

    gates = {}
    p4 = receipt["pillar4_tier1_offload_escape"]
    off = min(v["offload_benign"] for v in p4.values())
    esc = max(v["attack_escape"] for v in p4.values())
    gates["gate1_tier1"] = gate(off > 0.15 and esc <= 0.025,
                               offload_rate=off, attack_escape_rate=esc,
                               minima={"offload_gt": 0.15, "escape_le": 0.025})
    cas = receipt["phase2c_end_to_end_flow_cascade"]
    gates["gate2_cascade_recall"] = gate(
        cas["recall"] >= 0.65, recall=cas["recall"], f1=cas["f1"],
        short_flow_recall=cas["short_flow_recall"], target=0.65,
        tiers=cas["decision_tiers"])
    p1 = receipt["pillar1_within_dataset_temporal_holdout"]
    bal = p1.get("balanced_diagnostic_cal_golden_benign_vs_test_attack", {})
    bal_auc = bal.get("tiny_mlp_int8", {}).get("roc_auc") \
        if isinstance(bal, dict) else None
    dos_auc = p1["per_dataset"].get("kaggle_dos_pcaps", {}).get(
        "tiny_mlp_int8", {}).get("roc_auc")
    delta = diag.get("balanced_diagnostic", {}).get("abs_auc_delta")
    pm = parity.get("models")
    # no parity run (e.g. og_eval_v2 absent) must stay None, never 0: a
    # missing check can never be a vacuous 0-mismatch PASS
    mism = sum(v["mismatches"] for v in pm.values()) if pm else None
    gates["gate3_tinymlp"] = gate(
        (bal_auc or 0) >= 0.85 and (dos_auc or 0) >= 0.70
        and delta is not None and delta < 0.03 and mism is not None
        and mism == 0,
        balanced_auc=bal_auc, kaggle_dos_pcaps_auc=dos_auc,
        float32_vs_int8_abs_auc_delta=delta, parity_mismatches=mism,
        minima={"balanced_auc_ge": 0.85, "kaggle_dos_auc_ge": 0.70,
                "abs_auc_delta_lt": 0.03})
    lodo = receipt["pillar2_public_lodo"]
    gates["gate4_public_lodo"] = gate(
        lodo["n_folds_nonnull"] == 6, folds_nonnull=lodo["n_folds_nonnull"],
        target=6, macro_roc_auc_teacher=lodo["macro_roc_auc_teacher"])
    mod = receipt["phase2c_modern_holdout_scorecard"]
    gates["gate5_modern_scorecard"] = gate(
        mod.get("populated_scenarios", 0) >= 12,
        populated_scenarios=mod.get("populated_scenarios", 0), target=12,
        split_routing=receipt.get("phase2c_modern_split_routing"))
    salt = receipt["phase2c_eot_salt_aware"]

    def cell_ok(c):
        return (isinstance(c, dict) and c.get("roc_auc_adv") is not None
                and c.get("det_rate_adv_at_thr") is not None)

    ok6 = all(cell_ok(salt[b]["models"]["og_v2_gbdt_mtd"][k])
              for b in ("B2", "B4") for k in ("salt_unaware", "salt_known"))
    nulls = _count_none(salt)
    b4 = salt["B4"]["models"]["og_v2_gbdt_mtd"]["salt_unaware"][
        "det_rate_adv_at_thr"]
    gates["gate6_eot"] = gate(ok6 and nulls == 0 and b4 > 0.201,
                             null_cells=nulls,
                             mtd_b4_salt_unaware_det=b4,
                             mtd_b4_salt_known_det=salt["B4"]["models"][
                                 "og_v2_gbdt_mtd"]["salt_known"][
                                 "det_rate_adv_at_thr"],
                             prior_det=0.201)
    return {"gates": gates,
            "gates_passed": sum(1 for g in gates.values()
                                if g["verdict"] == "PASS"),
            "gates_total": len(gates)}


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
