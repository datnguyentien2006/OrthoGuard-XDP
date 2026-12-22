#!/usr/bin/env python3
"""Phase-2 errata: rescore the FROZEN models for Tables 4, 6 and 7.

Loads the frozen integer models (control_plane/v2/models/*.bin - NEVER
retrained), rebuilds the exact Phase-2 train/cal/test routing from the real
shards, and recomputes the three corrected evaluation blocks:

  * Table 4: end-to-end cascade (standard, non-strict - it matches the
    frozen Phase-2 receipt) + 4-point operating curve with
    strict_tier2=True (early-only flows are decided only by the shared
    Tier-0.5 + Tier-1 stages, so Tier-2 candidates are compared fairly),
  * Table 6: modern hard-negative scorecard with the calibrated cascade
    e2e rule (t05 > tau_05 OR mtd > tau_2 OR Tier-1 CLEAR_ATTACK),
  * Table 7: salt-aware EoT with a real per-flow secret salt, one shared
    candidate set scored by every model, and thresholds calibrated on the
    same min-of-N statistic that is reported.

Writes the errata receipt (default docs/receipts/v2/phase2-eval-errata/
phase2-errata-rescore.json).

Usage: python3 scripts/v2_rescore_frozen_phase2.py \
    --shards-dir datasets/v2_shards/ingest_v3 \
    --models-dir control_plane/v2/models \
    --out docs/receipts/v2/phase2-eval-errata/phase2-errata-rescore.json \
    --smoke-rows 80000 --smoke-shards 40

(--smoke-shards bounds the two-pass Parquet scan on the 15M-row raw
corpus; both smoke knobs are recorded in the receipt.)
"""
import argparse
import json
import platform
import struct
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import dataset_hygiene as H  # noqa: E402
from control_plane.v2 import parquet_io  # noqa: E402
from control_plane.v2.distill import eval_blocks as EB  # noqa: E402
from control_plane.v2.distill import evaluator as EV  # noqa: E402
from control_plane.v2.distill import export as E  # noqa: E402
from control_plane.v2.distill import students as S  # noqa: E402
from control_plane.v2.distill.data_loader import rss_mb  # noqa: E402

OG_EVAL = REPO / "tools" / "og_eval_v2" / "og_eval_v2"
FROZEN_RECEIPT = REPO / "docs" / "receipts" / "v2" / \
    "v2-phase2-distillation-eval.json"
# Streaming per-(dataset, family) flow caps of the frozen Phase-2 run
# (mirrors scripts/v2_run_phase2_local.py; the caps only bound the loader).
DEFAULT_CAPS = {
    "iot23_stratosphere": 600000,
    "kaggle_dns_tunneling": 150000,
    "kaggle_dos_pcaps": 500000,
    "kaggle_kitsune": 500000,
    "kaggle_tii_ssrc_23": 500000,
    "kaggle_attack_scenarios": 500000,
}


# --------------------------------------------------------------------------
# frozen model loading (OGM2 container, common/og_model_v2_abi.h)
# --------------------------------------------------------------------------
def read_bin(path):
    """Parse an OGM2 model binary into an export.GBDTModel/MLPModel.

    The container stores weights only (no threshold/views): those are
    recalibration outputs, recomputed below from the frozen scores and the
    calibration split - never retrained.
    """
    data = Path(path).read_bytes()
    magic, kind, n_units, score_shift = struct.unpack_from("<IIII", data, 0)
    if magic != E.MAGIC:
        raise ValueError("%s: bad OGM2 magic 0x%08x" % (path, magic))
    name = Path(path).stem
    off = 16
    if kind == E.KIND_GBDT:
        trees = []
        for _ in range(n_units):
            n_nodes, = struct.unpack_from("<I", data, off)
            off += 4
            nodes = []
            for _ in range(n_nodes):
                f, th, l, r, ls = struct.unpack_from("<iiiii", data, off)
                off += 20
                nodes.append({"feature": f, "threshold": th, "left": l,
                              "right": r, "leaf_score": ls})
            trees.append(nodes)
        if off != len(data):
            raise ValueError("%s: %d trailing bytes" % (path, len(data) - off))
        return E.GBDTModel(name, trees, score_shift=score_shift)
    if kind == E.KIND_MLP:
        # common/og_model_v2_abi.h: u32 n_in, mean_q4[n_in], inv_std_q8[n_in]
        # (one shared count - the frozen .bin files follow the ABI exactly).
        n_in, = struct.unpack_from("<I", data, off)
        off += 4
        mean_q4 = list(struct.unpack_from("<%di" % n_in, data, off))
        off += 4 * n_in
        inv_std_q8 = list(struct.unpack_from("<%di" % n_in, data, off))
        off += 4 * n_in
        layers = []
        for _ in range(n_units):
            nin, nout, shift = struct.unpack_from("<IIi", data, off)
            off += 12
            weights = []
            for _ in range(nout):
                weights.append(list(struct.unpack_from("<%db" % nin, data,
                                                       off)))
                off += nin
            bias = list(struct.unpack_from("<%di" % nout, data, off))
            off += 4 * nout
            layers.append({"in": nin, "out": nout, "shift": shift,
                           "weights": weights, "bias": bias})
        if off != len(data):
            raise ValueError("%s: %d trailing bytes" % (path, len(data) - off))
        return E.MLPModel(name, layers, mean_q4=mean_q4,
                          inv_std_q8=inv_std_q8)
    raise ValueError("%s: unknown OGM2 kind %d" % (path, kind))


def load_frozen_models(models_dir):
    """Load every frozen .bin and verify the loaded bytes against the file.

    GBDT containers round-trip byte-exactly. The MLP is verified
    structurally (full-file parse + the ABI single n_in count): the frozen
    file follows common/og_model_v2_abi.h while export.MLPModel.bin_bytes
    currently emits a second count, so byte equality is not applicable.
    """
    md = Path(models_dir)
    models = {}
    for name in ("tier0_5", "tier1_eps0", "tier1_eps05", "expert_0",
                 "expert_1", "expert_2", "tiny_mlp_int8", "vanilla",
                 "advtrain", "static_gbdt"):
        p = md / (name + ".bin")
        if not p.exists():
            raise SystemExit("missing frozen model %s" % p)
        m = read_bin(p)
        if isinstance(m, E.GBDTModel) and m.bin_bytes() != p.read_bytes():
            raise RuntimeError("%s: OGM2 round trip is not byte-exact" % p)
        models[name] = m
    experts = [models["expert_0"], models["expert_1"], models["expert_2"]]
    models["og_v2_gbdt_mtd"] = (experts, S.MTD_WEIGHTS)
    models["og_v2_gbdt_mtd30"] = (experts, S.MTD_WEIGHTS_30)
    models["og_v2_nomtd"] = (experts, [1, 1, 1])
    return models


# --------------------------------------------------------------------------
# split routing (exactly evaluator.run; nothing is trained)
# --------------------------------------------------------------------------
def route_splits(d):
    """Rebuild the Phase-2 train/cal/test masks and modern routing."""
    splits = {}
    modern_routing = None
    for code in np.unique(d["did"]):
        name = d["dataset_names"][int(code)]
        mask = d["did"] == code
        if name == H.MODERN_DATASET_ID:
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

    def uid_arr(key):
        out = set()
        for sp in splits.values():
            out |= set(sp[key])
        return np.fromiter(out, dtype=np.uint64)

    tr = np.isin(d["uid"], uid_arr("train"))
    ca = np.isin(d["uid"], uid_arr("cal"))
    te = np.isin(d["uid"], uid_arr("test"))
    return tr, ca, te, modern_routing


# --------------------------------------------------------------------------
# frozen-tree recalibration (thresholds / views are NOT in the .bin)
# --------------------------------------------------------------------------
class _FrozenTree:
    """Minimal sklearn-tree adapter over frozen GBDT nodes (apply only)."""

    def __init__(self, nodes):
        self.nodes = nodes

    def apply(self, X):
        out = np.empty(len(X), dtype=np.int64)
        nodes = self.nodes
        for j, x in enumerate(X):
            i = 0
            while nodes[i]["feature"] >= 0:
                nd = nodes[i]
                i = nd["left"] if x[nd["feature"]] <= nd["threshold"] \
                    else nd["right"]
            out[j] = i
        return out


def calibrate_frozen(tier05, tier1, d, tr, ca):
    """Recalibrate the Tier-0.5 threshold and Tier-1 leaf views.

    Same deterministic routines as the phase-2 training path
    (students.calibrate_tau / students._tier1_eval) applied to the FROZEN
    trees - no tree is fitted here.
    """
    cal_y = np.asarray(d["y"][ca])
    cal_stage = np.asarray(d["stage"][ca])
    ben12 = (cal_y == 0) & np.isin(cal_stage, (1, 2))
    if int(ben12.sum()) < 20:
        ben12 = cal_y == 0
    scores_cal = S.predict_many(tier05, d["X"][ca])
    thr05, fpr05 = S.calibrate_tau(scores_cal, ben12, S.TARGET_FPR)
    tier05.threshold = thr05
    tier05.views = {"threshold": thr05, "tau_05": thr05,
                    "target_fpr": S.TARGET_FPR,
                    "cal_fpr_at_tau": fpr05,
                    "n_cal_benign": int(ben12.sum()),
                    "recomputed_from_frozen_tree": True}
    # Tier-1 leaf classes: deterministic replay of _tier1_eval on the frozen
    # depth-5 tree (exactly how tier1_model derives its views).
    adapter = _FrozenTree(tier1.trees[0])
    stage_tr = np.asarray(d["stage"][tr])
    m34 = np.isin(stage_tr, (3, 4))
    mask = m34 if int(m34.sum()) >= 100 else np.ones(int(tr.sum()), bool)
    Xc, yc, fc = d["X"][ca], cal_y, np.asarray(d["fam"][ca])
    m34c = np.isin(cal_stage, (3, 4))
    if int(m34c.sum()) >= 20:
        Xc, yc, fc = Xc[m34c], yc[m34c], fc[m34c]
    ev = S._tier1_eval(adapter, d["X"][tr][mask], d["y"][tr][mask], Xc, yc,
                      0.05, 0, ycal_fam=fc)
    tier1.views = {"leaf_class": ev["leaf_class"],
                   "leaf_stats": ev["leaf_stats"], "eps_frac": 0.05,
                   "offload_benign": round(ev["offload"], 4),
                   "attack_escape": round(ev["escape"], 4),
                   "clear_attack_benign_fpr": round(ev["ca_fpr"], 4),
                   "n_clear_benign_leaves": ev["n_clear_benign"],
                   "recomputed_from_frozen_tree": True}
    return {"tau_05": int(thr05), "tau_05_cal_fpr": fpr05,
            "n_cal_benign_stage12": int(ben12.sum()),
            "tier1_views": {k: tier1.views[k] for k in
                            ("offload_benign", "attack_escape",
                             "clear_attack_benign_fpr",
                             "n_clear_benign_leaves")}}


def tier1_codes(tier1, X):
    """Per-row Tier-1 code: 0 no decision, 1 CLEAR_BENIGN, 2 CLEAR_ATTACK."""
    ka = tier1.views["leaf_class"]
    out = np.zeros(len(X), dtype=np.int8)
    for j, x in enumerate(X):
        c = ka.get(tier1.leaf_index(x))
        if c == "CLEAR_ATTACK":
            out[j] = 2
        elif c == "CLEAR_BENIGN":
            out[j] = 1
    return out


# --------------------------------------------------------------------------
# Table 4 / 6 / 7
# --------------------------------------------------------------------------
def compute_table4(dcal, dte, scores_cal, scores_test, models):
    cal_y = np.asarray(dcal["y"])
    cal_stage = np.asarray(dcal["stage"])
    ben12 = (cal_y == 0) & np.isin(cal_stage, (1, 2))
    ben34 = (cal_y == 0) & np.isin(cal_stage, (3, 4))
    if int(ben12.sum()) < 20:
        ben12 = cal_y == 0
    if int(ben34.sum()) < 20:
        ben34 = cal_y == 0
    thr05 = int(models["tier0_5"].threshold)
    tau2, fpr2 = S.calibrate_tau(scores_cal["og_v2_gbdt_mtd"], ben34,
                                S.TARGET_FPR)
    tau_sum, sum_scale, fpr_sum = EB.fused_threshold(
        scores_cal, "og_v2_gbdt_mtd", ben12, S.TARGET_FPR)
    tau_tie = EB.tie_threshold(scores_cal, "og_v2_gbdt_mtd", ben12, thr05,
                               S.TARGET_FPR)
    cascade = EB.flow_cascade(dte, scores_test, models, mtd_thr=tau2,
                              mtd_thr_short=tau2, sum_thr=tau_sum,
                              sum_scale=sum_scale, tie_thr=tau_tie)
    cascade["tau_2_calibration"] = {
        "tau_2": tau2, "target_fpr": S.TARGET_FPR,
        "cal_fpr_at_tau": fpr2, "n_cal_benign_stage34": int(ben34.sum()),
        "tau_sum": tau_sum, "tau_sum_cal_fpr": fpr_sum,
        "sum_scale": [round(v, 6) for v in sum_scale],
        "tau_tie": tau_tie, "n_cal_benign_stage12": int(ben12.sum())}
    curve = EB.flow_operating_curve(dcal, dte, scores_cal, scores_test,
                                   models, strict_tier2=True)
    return {"headline_cascade": cascade,
            "operating_curve_strict_tier2": curve}


def compute_table6(dte, scores_test, models, tau2, thr05):
    t1 = models["tier1_eps05"]
    code = tier1_codes(t1, dte["X"])
    card = EB.modern_scorecard(dte, scores_test, models, tau_2=tau2,
                               t05_thr=thr05, t1_code=code)
    card["tier1_code_distribution"] = {
        str(k): int((code == k).sum()) for k in (0, 1, 2)}
    card["tier1_code_legend"] = {"0": "no Tier-1 decision (ESCALATE)",
                                 "1": "CLEAR_BENIGN",
                                 "2": "CLEAR_ATTACK"}
    return card


def compute_table7(models, dcal, dte, n_ben, n_atk):
    return EB.eot_salt_aware(models, dcal, dte, n_ben=n_ben, n_atk=n_atk)


# --------------------------------------------------------------------------
# consistency checks & frozen-receipt cross-check
# --------------------------------------------------------------------------
def consistency_checks(table4, table6, table7):
    dt = table6.get("dns_tunnel_vs_cdn")
    if not dt:
        checks = {"table6_tunnel_e2e_ge_tier05": {
            "skipped": table6.get("skipped", "dns_tunnel_vs_cdn absent")}}
    else:
        both = dt.get("tunnel_e2e_rate") is not None \
            and dt.get("tunnel_tier05_rate") is not None
        checks = {"table6_tunnel_e2e_ge_tier05": {
            "tunnel_e2e_rate": dt.get("tunnel_e2e_rate"),
            "tunnel_tier05_rate": dt.get("tunnel_tier05_rate"),
            "holds": (dt["tunnel_e2e_rate"] >= dt["tunnel_tier05_rate"])
            if both else None,
            "reason": (None if both
                       else "scenario rows absent from this split")}}
    inv = {}
    for tgt, row in table4["operating_curve_strict_tier2"].items():
        vals = {name: m["short_flow_recall"]
                for name, m in row["models"].items()}
        inv[tgt] = {"short_flow_recall": vals,
                    "identical_across_tier2": len(set(vals.values())) == 1}
    checks["table4_short_flow_independent_of_tier2"] = inv
    su = table7["B4"]["models"]["og_v2_gbdt_mtd"]["salt_unaware"]
    nm = table7["B4"]["models"]["og_v2_nomtd"]
    checks["table7_salt_unaware_differs_from_nomtd"] = {
        "salt_unaware_roc_auc_clean": su["roc_auc_clean"],
        "nomtd_roc_auc_clean": nm["roc_auc_clean"],
        "salt_unaware_roc_auc_adv": su["roc_auc_adv"],
        "nomtd_roc_auc_adv": nm["roc_auc_adv"],
        "differs": (su["roc_auc_clean"] != nm["roc_auc_clean"]
                    or su["roc_auc_adv"] != nm["roc_auc_adv"])}
    return checks


def frozen_cross_check(table4, table6, thr, smoke):
    """Compare against the frozen receipt (exact only on a full run)."""
    if not FROZEN_RECEIPT.exists():
        return {"skipped": "frozen receipt missing: %s" % FROZEN_RECEIPT}
    old = json.loads(FROZEN_RECEIPT.read_text(encoding="utf-8"))
    oc = old["phase2c_end_to_end_flow_cascade"]
    om = old["phase2c_modern_holdout_scorecard"]["dns_tunnel_vs_cdn"]
    o05row = old["phase2c_fpr_operating_curve"]["target_0.5pct"]["models"]
    new = {
        "tau_05": {"frozen": oc["thresholds"]["tau_05"],
                   "rescore": thr["tau_05"]},
        "tau_2": {"frozen": oc["thresholds"]["tau_2"],
                  "rescore": table4["headline_cascade"]["thresholds"][
                      "tau_2"]},
        "tunnel_tier05_rate": {"frozen": om["tunnel_tier05_rate"],
                               "rescore": (table6.get("dns_tunnel_vs_cdn")
                                           or {}).get("tunnel_tier05_rate")},
        "tunnel_e2e_rate_frozen_bug": {
            "frozen": om["tunnel_e2e_rate"],
            "rescore": (table6.get("dns_tunnel_vs_cdn")
                        or {}).get("tunnel_e2e_rate")},
        "short_flow_recall_at_0.5pct": {
            name: {"frozen": o05row[name]["short_flow_recall"]}
            for name in ("og_v2_gbdt_mtd", "og_v2_nomtd", "tiny_mlp_int8")},
        "tier1_offload_frozen": old["pillar4_tier1_offload_escape"][
            "tier1_eps05"]["offload_benign"],
        "tier1_offload_rescore": thr["tier1_views"]["offload_benign"]}
    for name, row in table4["operating_curve_strict_tier2"].get(
            "target_0.5pct", {}).get("models", {}).items():
        new["short_flow_recall_at_0.5pct"].get(name, {})[
            "rescore_strict_tier2"] = row["short_flow_recall"]
    exact = not smoke.get("is_smoke_run", False)
    new["expected_to_match"] = exact
    new["note"] = (
        "full-corpus rescore must reproduce tau_05/tau_2 exactly; this run "
        "is a smoke run, so only the direction of the fixes is checked"
        if not exact else
        "full-corpus run: tau_05/tau_2 must match the frozen receipt exactly")
    return new


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def select_shards(paths, limit):
    """Shard subset for a smoke run: all tiny modern shards + a strided rest.

    The Parquet loader scans every shard twice, so a smoke run bounds the
    scan by shard count as well as by --smoke-rows. ``limit`` caps the
    NON-modern shards (taken evenly spaced over the sorted list, which is
    grouped per dataset, so each dataset keeps its proportional share);
    every og_modern_cia shard is always kept because they are tiny and
    Table 6 needs all C-I-A scenarios. The chosen subset is recorded in
    the receipt.
    """
    paths = list(paths)
    if not limit:
        return paths
    modern = [p for p in paths if H.MODERN_DATASET_ID in Path(p).name]
    rest = [p for p in paths if H.MODERN_DATASET_ID not in Path(p).name]
    if limit >= len(rest):
        return paths
    stride = int(np.ceil(len(rest) / float(limit)))
    return sorted(modern + rest[::stride][:limit])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--shards-dir", required=True)
    ap.add_argument("--models-dir", default=str(REPO / "control_plane" / "v2"
                                               / "models"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--smoke-rows", type=int, default=0,
                    help="row cap for a fast check (0 = use --row-cap)")
    ap.add_argument("--row-cap", type=int, default=3200000,
                    help="full-run row cap, matching the frozen Phase-2 "
                         "runner (scripts/v2_run_phase2_local.py); "
                         "--smoke-rows overrides it")
    ap.add_argument("--smoke-shards", type=int, default=0,
                    help="cap on NON-modern shards for a fast check "
                         "(0 = all shards; the loader scans every shard "
                         "twice; og_modern_cia shards are always kept)")
    ap.add_argument("--eot-ben", type=int, default=600)
    ap.add_argument("--eot-atk", type=int, default=600)
    ap.add_argument("--no-caps", action="store_true")
    a = ap.parse_args(argv)
    t0 = time.time()
    all_paths = sorted(str(p) for p in Path(a.shards_dir).rglob("*.parquet"))
    if not all_paths:
        raise SystemExit("no parquet shards under %s" % a.shards_dir)
    paths = select_shards(all_paths, a.smoke_shards)
    caps = None if a.no_caps else DEFAULT_CAPS
    effective_cap = a.smoke_rows if a.smoke_rows else a.row_cap
    print("shards=%d/%d row_cap=%d effective_cap=%d rss_mb=%.1f"
          % (len(paths), len(all_paths), a.row_cap, effective_cap, rss_mb()),
          flush=True)
    d = EV.load_rows(paths, cap=effective_cap, dataset_caps=caps)
    tr, ca, te, modern_routing = route_splits(d)
    dcal, dte = EV.subset(d, ca), EV.subset(d, te)
    print("rows=%d train=%d cal=%d test=%d"
          % (len(d["y"]), int(tr.sum()), int(ca.sum()), int(te.sum())),
          flush=True)
    models = load_frozen_models(a.models_dir)
    thr = calibrate_frozen(models["tier0_5"], models["tier1_eps05"],
                          d, tr, ca)
    print("tau_05=%d tier1_offload=%s (%.1fs)"
          % (thr["tau_05"], thr["tier1_views"]["offload_benign"],
             time.time() - t0), flush=True)
    score_models = {k: models[k] for k in
                    ("tier0_5", "tier1_eps05", "og_v2_gbdt_mtd",
                     "og_v2_nomtd", "tiny_mlp_int8", "vanilla", "advtrain",
                     "static_gbdt")}
    scores_cal = EV.score_all(score_models, dcal["X"])
    scores_test = EV.score_all(score_models, dte["X"])
    print("scored (%.1fs)" % (time.time() - t0), flush=True)
    parity = {"skipped": "C evaluator not built"}
    if OG_EVAL.exists():
        with tempfile.TemporaryDirectory(prefix="og_rescore_parity_") as wd:
            parity = {"models": EV.parity_check(models, dte,
                                                min(64, len(dte["y"])), wd),
                      "rows_per_model": min(64, len(dte["y"])),
                      "c_evaluator": str(OG_EVAL)}
    table4 = compute_table4(dcal, dte, scores_cal, scores_test, models)
    print("table4 done (%.1fs)" % (time.time() - t0), flush=True)
    tau2 = table4["headline_cascade"]["tau_2_calibration"]["tau_2"]
    table6 = compute_table6(dte, scores_test, models, tau2, thr["tau_05"])
    print("table6 done (%.1fs)" % (time.time() - t0), flush=True)
    table7 = compute_table7(models, dcal, dte, a.eot_ben, a.eot_atk)
    print("table7 done (%.1fs)" % (time.time() - t0), flush=True)
    checks = consistency_checks(table4, table6, table7)
    smoke_tag = ({"smoke_rows": a.smoke_rows, "smoke_shards": a.smoke_shards,
                  "rows_loaded": int(len(d["y"])),
                  "is_smoke_run": bool(a.smoke_rows or a.smoke_shards)}
                 if (a.smoke_rows or a.smoke_shards)
                 else {"is_smoke_run": False, "rows_loaded": int(len(d["y"]))})
    smoke_tag["wall_s"] = round(time.time() - t0, 1)
    receipt = {
        "schema": "orthoguard-v2-phase2-errata-rescore/1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "command": " ".join([sys.executable] + sys.argv),
        "environment": {
            "host": "%s %s" % (platform.system(), platform.release()),
            "wsl2": "microsoft" in platform.release().lower(),
            "python": platform.python_version(),
            "numpy": np.__version__,
            "rss_mb": rss_mb()},
        "inputs": {
            "shards_dir": str(Path(a.shards_dir).resolve()),
            "models_dir": str(Path(a.models_dir).resolve()),
            "n_shards_available": len(all_paths),
            "n_shards_used": len(paths),
            "shards_used": [str(Path(p).relative_to(Path(a.shards_dir)))
                            for p in paths] if a.smoke_shards else "all",
            "row_cap": a.row_cap,
            "effective_row_cap": effective_cap,
            "dataset_caps": caps,
            "frozen_receipt": str(FROZEN_RECEIPT.relative_to(REPO))
            if FROZEN_RECEIPT.exists() else None},
        "run": smoke_tag,
        "splits": {"train_rows": int(tr.sum()), "cal_rows": int(ca.sum()),
                   "test_rows": int(te.sum()),
                   "modern_split_routing": modern_routing
                   or {"skipped": "og_modern_cia absent"}},
        "frozen_model_load": {
            "source": "OGM2 .bin weights only (never retrained)",
            "container_verification": {
                "gbdt": "byte-exact round trip",
                "mlp": "structural (full-file parse; the frozen container "
                       "follows common/og_model_v2_abi.h with a single n_in "
                       "count)"},
            "recalibrated_not_retrained": thr,
            "c_parity": parity},
        "bug_fixes": [
            {"id": "BUG1", "file": "control_plane/v2/distill/eval_blocks.py",
             "function": "modern_scorecard",
             "before": "e2e rate used the raw uncalibrated mtd > 0 cut",
             "after": "e2e = cascade decision t05 > tau_05 OR mtd > tau_2 "
                      "OR (optional) Tier-1 CLEAR_ATTACK; assert "
                      "tunnel_e2e >= tunnel_tier05; e2e_rule recorded"},
            {"id": "BUG2", "file": "control_plane/v2/distill/eval_blocks.py",
             "function": "flow_cascade / flow_operating_curve",
             "before": "short-flow fallback used per-model tau_2/fused/tie "
                       "thresholds, so swapping Tier-2 moved short recall",
             "after": "strict_tier2=True decides early-only flows only by "
                      "the shared Tier-0.5 alarm (tau_05) and Tier-1 leaf "
                      "classes; the curve runs strict"},
            {"id": "BUG3", "file": "control_plane/v2/distill/eval_blocks.py",
             "function": "eot_salt_aware",
             "before": "salt_unaware == NoMTD by symmetry; one shared rng "
                       "advanced across models; clean-calibrated threshold vs "
                       "min-of-5 statistic",
             "after": "real per-flow salt splitmix64(flow_uid) %% 3 with the "
                      "adversary optimizing the expected (mean) score; ONE "
                      "shared candidate set scored by every model; min-of-N "
                      "for all models with thresholds calibrated on the same "
                      "min-of-N statistic"}],
        "table4_flow_cascade_and_operating_curve": table4,
        "table6_modern_scorecard": table6,
        "table7_eot_salt_aware": table7,
        "consistency_checks": checks,
        "frozen_receipt_cross_check": frozen_cross_check(
            table4, table6, thr, smoke_tag),
        "honesty_list": {
            "verified": [
                "OGM2 .bin GBDT models parsed and re-serialized "
                "byte-exactly; the MLP container is verified structurally "
                "(full-file parse against common/og_model_v2_abi.h)",
                "all reported rates/metrics are computed by this script from "
                "the frozen models on the real corpus shards"]
            + (["C-reference integer parity of every loaded .bin model"]
               if OG_EVAL.exists() else []),
            "unverified_or_mock": [
                "the frozen run's exact split cannot be reproduced from a "
                "subsampled corpus; tau_05/tau_2 match the frozen receipt "
                "only on a full-corpus run",
                "Tier-0.5 threshold and Tier-1 leaf views are recalibrated "
                "from the frozen scores/tree (the .bin stores weights only), "
                "using the same deterministic routines as training"],
            "not_done_or_blocked": [
                "kernel/XDP execution (owned by the primary agent; no "
                "NetNS/XDP mutation is performed by this worker)",
                "full 1.02M-row corpus rescore (smoke run only, by dispatch "
                "instruction)" if (a.smoke_rows or a.smoke_shards) else
                "full corpus run performed"]
            + ([] if OG_EVAL.exists() else [
                "C-reference integer parity not run (og_eval_v2 not "
                "built)"])},
    }
    parquet_io.write_json(a.out, receipt)
    print("wrote %s (%.1fs, rss_mb=%.1f)"
          % (a.out, time.time() - t0, rss_mb()), flush=True)
    print("checks: tunnel_e2e>=tier05=%s short_invariant=%s salt!=nomtd=%s"
          % (checks["table6_tunnel_e2e_ge_tier05"].get("holds"),
             all(v["identical_across_tier2"]
                 for v in checks[
                     "table4_short_flow_independent_of_tier2"].values()),
             checks["table7_salt_unaware_differs_from_nomtd"]["differs"]),
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
