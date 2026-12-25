#!/usr/bin/env python3
"""Phase-2 errata: rescore the FROZEN models for Tables 4, 6 and 7.

Loads the frozen integer models (control_plane/v2/models/*.bin - NEVER
retrained), rebuilds the exact Phase-2 train/cal/test routing from the real
shards, and recomputes the three corrected evaluation blocks:

  * Table 4: end-to-end cascade with strict_tier2=True (the flow_cascade
    default: early-only flows are decided only by the shared Tier-0.5 +
    Tier-1 stages, so Tier-2 candidates are compared fairly) + 4-point
    operating curve, also strict; tau_sum/sum_scale/tau_tie are
    report-only legacy knobs that no longer decide early-only flows,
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
import hashlib
import json
import platform
import re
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
from control_plane.v2 import parquet_io, schema_v2  # noqa: E402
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
# Shipped operating point (Phase 4B-3 correction): the clean component of
# every head is the tie-safe calibrate_tau (interpolated quantile plus
# tie-safe index fallback, so its realized clean FPR <= target by
# construction; integer grids floored/ceiled, float grids preserved). The
# two head families then combine it with the modern-cal benign guard
# differently:
#   * Tier-2 heads (tau_2_gbdt, tau_2_mlp): tau = max(tau_clean_tie_safe,
#     guard_floor_tie_safe) - the guard can only RAISE tau (max-rule).
#   * Tier-0.5 head (tau_05, the recall gate): tau_05 = min(
#     tau_clean_tie_safe, guard_floor_smooth), where guard_floor_smooth is
#     students.smooth_quantile (linear-interpolated order statistic, int
#     floor, no tie snap) at guard_q on the modern cal benign scores. The
#     smooth guard is used ONLY here: the tie-safe tau_clean can snap to a
#     tie-block top (2384, recall 0.594, Gate 2 fail) while the smooth
#     guard point (-2965) passed Gate 2 (recall 0.6542), so the min-rule
#     keeps the recall gate from being pinned at the tie-block top. The
#     realized clean and modern FPRs at the final tau are recorded
#     verbatim for every head.
SHIPPED_TARGET_FPR = 0.015
SHIPPED_GUARD_Q = 0.985

# Phase 4B-2 Tier-1 CLEAR_ATTACK rule (frozen tree, zero retrain): a leaf is
# CLEAR_ATTACK only with zero benign collisions in BOTH the clean public cal
# benign cohort (all snapshot stages: stage-3/4 admission rows plus the
# stage-1/2 benign snapshots of the same clean-public flows) and the modern
# cal benign cohort; colliding leaves escalate to Tier-2 (ESCALATE, code 0).
TIER1_CLEAR_ATTACK_RULE = (
    "CLEAR_ATTACK requires zero benign collisions in BOTH clean public cal "
    "benign (all snapshot stages) and modern cal benign; any colliding "
    "CLEAR_ATTACK leaf is demoted to ESCALATE (code 0) so its flows escalate "
    "to Tier-2")


def _tier1_views_from_eval(ev, extra=None):
    """Views dict persisted in specs from a students._tier1_eval result."""
    views = {
        "leaf_class": ev["leaf_class"],
        "leaf_stats": ev["leaf_stats"],
        "eps_frac": 0.05,
        "offload_benign": round(ev["offload"], 4),
        "attack_escape": round(ev["escape"], 4),
        "clear_attack_benign_fpr": round(ev["ca_fpr"], 4),
        "ca_fpr_modern_benign": ev.get("ca_fpr_modern_benign"),
        "n_clear_benign_leaves": ev["n_clear_benign"],
        "clear_attack_rule": TIER1_CLEAR_ATTACK_RULE,
        "n_clear_attack_leaves_before": ev["n_clear_attack_leaves_before"],
        "n_clear_attack_leaves_after": ev["n_clear_attack_leaves_after"],
        "n_clear_attack_leaves_demoted": ev["n_clear_attack_leaves_demoted"],
        "clear_attack_benign_collision_rows":
            ev["clear_attack_benign_collision_rows"],
        "clear_attack_clean_benign_collision_rows":
            ev["clear_attack_clean_benign_collision_rows"],
        "clear_attack_modern_benign_collision_rows":
            ev["clear_attack_modern_benign_collision_rows"],
        "clear_attack_leaves_with_clean_benign_collisions":
            ev["clear_attack_leaves_with_clean_benign_collisions"],
        "clear_attack_leaves_with_modern_benign_collisions":
            ev["clear_attack_leaves_with_modern_benign_collisions"],
        "n_clean_public_cal_benign": ev["n_clean_public_cal_benign"],
        "n_extra_clean_public_benign_collision_rows":
            ev["n_extra_clean_public_benign_collision_rows"],
        "n_clean_public_benign_collision_cal":
            ev["n_clean_public_benign_collision_cal"],
        "n_modern_cal_benign": ev["n_modern_cal_benign"],
        "recomputed_from_frozen_tree": True,
    }
    if extra:
        views.update(extra)
    return views


TIER1_VIEW_KEYS = (
    "offload_benign", "attack_escape", "clear_attack_benign_fpr",
    "n_clear_benign_leaves", "n_clear_attack_leaves_before",
    "n_clear_attack_leaves_after", "n_clear_attack_leaves_demoted",
    "clear_attack_benign_collision_rows",
    "clear_attack_clean_benign_collision_rows",
    "clear_attack_modern_benign_collision_rows",
    "n_clean_public_cal_benign",
    "n_extra_clean_public_benign_collision_rows",
    "n_clean_public_benign_collision_cal",
    "n_modern_cal_benign")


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

    Every container - GBDT and the int8 MLP - round-trips byte-exactly
    through read_bin()/bin_bytes(): both follow the flat OGM2 layout of
    common/og_model_v2_abi.h, so a silent parse drift is a hard error.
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
        if m.bin_bytes() != p.read_bytes():
            raise RuntimeError("%s: OGM2 round trip is not byte-exact" % p)
        models[name] = m
    experts = [models["expert_0"], models["expert_1"], models["expert_2"]]
    models["og_v2_gbdt_mtd"] = (experts, S.MTD_WEIGHTS)
    models["og_v2_gbdt_mtd30"] = (experts, S.MTD_WEIGHTS_30)
    models["og_v2_nomtd"] = (experts, [1, 1, 1])
    return models


def _int_keyed(d):
    return {int(k): v for k, v in d.items()} if isinstance(d, dict) else d


# Deterministic order evaluator.export_models writes the .bin/specs entries
# in; the specs entry NAMES are the model-internal names ("tier1" twice,
# "tinymlp_int8"), not the .bin stems, so entries are paired by position and
# every pair is structurally validated.
SPEC_EXPORT_ORDER = ("tier0_5", "tier1_eps0", "tier1_eps05", "expert_0",
                     "expert_1", "expert_2", "tiny_mlp_int8", "vanilla",
                     "advtrain", "static_gbdt")


def _spec_describes(m, s):
    """Structural check that a specs entry describes a loaded model."""
    kind = s.get("kind")
    if isinstance(m, E.MLPModel):
        return (kind == "mlp"
                and s.get("dims") == [m.layers[0]["in"]]
                + [ly["out"] for ly in m.layers])
    if isinstance(m, E.GBDTModel):
        return (kind == "gbdt"
                and s.get("n_trees") == len(m.trees)
                and s.get("n_nodes") == sum(len(t) for t in m.trees))
    return False


def attach_specs(models, specs_path):
    """Reattach exported thresholds/views onto the frozen weight-only models.

    The OGM2 .bin container stores weights only. og_models_v2_specs.json
    (written by evaluator.export_models through export.write_specs) carries
    the Tier-0.5 threshold and the Tier-1 leaf classes/views of the live
    models, so the frozen replay can use the live operating point instead
    of re-deriving a different one from the rebuilt cal split. A missing
    file or missing fields is a no-op.
    """
    path = Path(specs_path)
    if not path.exists():
        return {"specs": str(path), "found": False, "attached": []}
    spec = json.loads(path.read_text(encoding="utf-8"))
    abi = spec.get("abi_sha256")
    if abi is not None and abi != schema_v2.ABI_SHA256:
        raise RuntimeError("%s: ABI %s != current %s"
                           % (path, abi, schema_v2.ABI_SHA256))
    entries = spec.get("models", [])
    ordered = [(n, models.get(n)) for n in SPEC_EXPORT_ORDER]
    pairs, mapping = [], "none"
    if (len(entries) == len(ordered)
            and all(m is not None for _, m in ordered)
            and all(_spec_describes(m, s)
                    for (_, m), s in zip(ordered, entries))):
        pairs = [(n, m, s) for (n, m), s in zip(ordered, entries)]
        mapping = "export_order"
    else:
        # conservative fallback: only unambiguous name matches
        counts = {}
        for s in entries:
            counts[s.get("name")] = counts.get(s.get("name"), 0) + 1
        for n, m in ordered:
            if m is None:
                continue
            cand = [s for s in entries if counts.get(s.get("name")) == 1
                    and s.get("name") in (n, m.name)]
            if len(cand) == 1 and _spec_describes(m, cand[0]):
                pairs.append((n, m, cand[0]))
        mapping = "unique_name"
    attached = []
    for name, m, s in pairs:
        got = []
        if s.get("threshold") is not None:
            m.threshold = int(s["threshold"])
            got.append("threshold")
        if isinstance(m, E.GBDTModel) and s.get("views") is not None:
            views = dict(s["views"])
            for key in ("leaf_class", "leaf_stats"):
                if isinstance(views.get(key), dict):
                    views[key] = _int_keyed(views[key])
            m.views = views
            got.append("views")
        m.spec_fields = frozenset(got)
        if got:
            attached.append({"name": name, "attached": got})
    return {"specs": str(path), "found": True, "mapping": mapping,
            "abi_sha256": abi, "n_models_in_specs": len(entries),
            "attached": attached}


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


def _benign_tau_cohorts(cal_y, cal_stage, mod, hn=None):
    """Shared clean-benign tau cohorts for every threshold site (4B-3 QA).

    calibrate_frozen, compute_table4 and recalibrate_and_export MUST build
    ben12/ben34 identically or the shipped tau and the Table-4 headline
    tau_2 can silently drift apart on small/smoke cohorts. One rule: clean
    public (modern excluded) benign in stage 1/2 (ben12) / 3/4 (ben34),
    with the optional hard-negative mask unioned in, falling back to ALL
    clean public benign when a stage cohort has <20 rows. Returns
    (ben12, ben34, meta) with counts + fallback flags for the receipt.
    """
    cal_y = np.asarray(cal_y)
    cal_stage = np.asarray(cal_stage)
    mod = np.asarray(mod, dtype=bool)
    hn = (np.zeros(len(cal_y), dtype=bool) if hn is None
          else np.asarray(hn, dtype=bool))
    clean_ben = (cal_y == 0) & ~mod
    ben12 = clean_ben & (np.isin(cal_stage, (1, 2)) | hn)
    ben34 = clean_ben & (np.isin(cal_stage, (3, 4)) | hn)
    fb12 = int(ben12.sum()) < 20
    fb34 = int(ben34.sum()) < 20
    if fb12:
        ben12 = clean_ben
    if fb34:
        ben34 = clean_ben
    return ben12, ben34, {
        "n_ben12": int(ben12.sum()), "n_ben34": int(ben34.sum()),
        "ben12_fallback_all_clean": bool(fb12),
        "ben34_fallback_all_clean": bool(fb34),
        "n_clean_benign_cal": int(clean_ben.sum())}


def calibrate_frozen(tier05, tier1, d, tr, ca, hard_neg_cal=None,
                     modern_cal=None):
    """Use the exported operating point or, without specs, recalibrate it.

    When og_models_v2_specs.json supplied the threshold/views they are used
    VERBATIM (threshold_source="spec"): tau_05 and the Tier-1 leaf classes
    are the live model's operating point, so the frozen rescore reproduces
    them exactly instead of deriving different values from the rebuilt cal
    split. Without specs the deterministic phase-2 routines are replayed
    (threshold_source="recalibrated") - tau_05 through the Phase 4B-3
    Tier-0.5 rule on clean public cal benign (og_modern_cia excluded
    from the FPR cohort; tau_05 = min(tau_clean_tie_safe,
    guard_floor_smooth), the smooth modern guard used only on this
    recall-gate head; a legacy n_cal_benign_rows_in_tau key is accepted
    only as a backwards-compatibility fallback, never heldout_eval),
    Tier-1 through students._tier1_eval on the frozen tree over the same
    cal cohort _rebuild_tier1_views uses (clean stage-3/4 | modern
    benign). No tree is fitted either way.
    """
    cal_y = np.asarray(d["y"][ca])
    cal_stage = np.asarray(d["stage"][ca])
    mod_cal = (np.zeros(len(cal_y), dtype=bool) if modern_cal is None
               else np.asarray(modern_cal, dtype=bool))
    spec_tau = (tier05.views or {}).get("tau_05")
    if ("views" in getattr(tier05, "spec_fields", frozenset())
            and spec_tau is not None):
        # Spec operating point, verbatim: threshold and views untouched.
        if "threshold" in tier05.spec_fields:
            assert int(spec_tau) == int(tier05.threshold), (
                "spec views tau_05 %s != spec threshold %s"
                % (spec_tau, tier05.threshold))
        thr05 = int(spec_tau)
        tier05.threshold = thr05
        fpr05 = tier05.views.get("cal_fpr_at_tau")
        n_ben = tier05.views.get("n_cal_benign")
        # Cal hard-neg rows that reach the tau set: current key first, then
        # the legacy pre-upweight key (accepted only as a backwards-
        # compatibility fallback; the current specs carry
        # n_cal_hard_neg_rows). The source is recorded.
        hnu = tier05.views.get("hard_neg_upweight") or {}
        if hnu.get("n_cal_hard_neg_rows") is not None:
            n_hn = hnu["n_cal_hard_neg_rows"]
            hn_key_source = "hard_neg_upweight.n_cal_hard_neg_rows"
        elif hnu.get("n_cal_benign_rows_in_tau") is not None:
            n_hn = hnu["n_cal_benign_rows_in_tau"]
            hn_key_source = "legacy"
        elif tier05.views.get("n_cal_benign_rows_in_tau") is not None:
            n_hn = tier05.views["n_cal_benign_rows_in_tau"]
            hn_key_source = "legacy"
        else:
            n_hn = None
            hn_key_source = "absent"
        tau_source = "spec"
    else:
        hn_cal = (np.zeros(len(cal_y), dtype=bool) if hard_neg_cal is None
                  else np.asarray(hard_neg_cal, dtype=bool))
        ben12, _ben34_unused, _cohort_meta = _benign_tau_cohorts(
            cal_y, cal_stage, mod_cal, hn_cal)
        scores_cal = S.predict_many(tier05, d["X"][ca])
        # Phase 4B-3 Tier-0.5 rule (min-rule with the smooth guard, used
        # only on this recall-gate head): route the no-specs fallback
        # through calibrate_guarded exactly as recalibrate_and_export
        # does, so the fallback cannot drift from the shipped point.
        modern_ben = (cal_y == 0) & mod_cal
        g05 = calibrate_guarded(scores_cal, ben12, modern_ben,
                                target=SHIPPED_TARGET_FPR,
                                guard_q=SHIPPED_GUARD_Q,
                                guard_rule="min_smooth")
        thr05, fpr05 = g05["tau"], g05["clean_fpr_at_tau"]
        tier05.threshold = thr05
        n_ben, n_hn = int(ben12.sum()), int((ben12 & hn_cal).sum())
        hn_key_source = "recomputed"
        tier05.views = {"threshold": thr05, "tau_05": thr05,
                        "target_fpr": g05["target_fpr"],
                        "cal_fpr_at_tau": fpr05,
                        "tau_clean": g05["tau_clean"],
                        "clean_fpr_at_tau_clean":
                            g05["clean_fpr_at_tau_clean"],
                        "guard_floor": g05["guard_floor"],
                        "guard_floor_method": g05["guard_method"],
                        "guard_rule": g05["guard_rule"],
                        "guard_active": g05["guard_active"],
                        "modern_fpr_at_tau": g05["modern_fpr_at_tau"],
                        "rule": g05["rule"],
                        "target_fpr_scope": g05["target_fpr_scope"],
                        "n_cal_benign": n_ben,
                        "n_cal_hard_neg_rows": n_hn,
                        "recomputed_from_frozen_tree": True}
        tau_source = "recalibrated"
    if ((tier1.views or {}).get("leaf_class")
            and "views" in getattr(tier1, "spec_fields", frozenset())):
        # Tier-1 spec views verbatim: they ARE the live decision surface.
        t1_source = "spec"
    else:
        # No specs: deterministic replay of _tier1_eval on the frozen
        # depth-5 tree (exactly how tier1_model derives its views).
        adapter = _FrozenTree(tier1.trees[0])
        stage_tr = np.asarray(d["stage"][tr])  # train-stage filter
        m34 = np.isin(stage_tr, (3, 4))
        mask = m34 if int(m34.sum()) >= 100 else np.ones(int(tr.sum()), bool)
        Xcal_all = d["X"][ca]
        Xc, yc, fc = Xcal_all, cal_y, np.asarray(d["fam"][ca])
        # Same cal cohort as _rebuild_tier1_views: clean public stage-3/4
        # rows (benign + attack, so escape budgets bind) PLUS the modern
        # cal benign cohort stage-INDEPENDENT (so the either-cohort
        # collision rule cannot go vacuous); modern stage-3/4 attack rows
        # stay out of the escape denominator.
        clean34 = np.isin(cal_stage, (3, 4)) & ~mod_cal
        if int(clean34.sum()) < 20:
            clean34 = ~mod_cal
        modern_ben_c = (cal_y == 0) & mod_cal
        tier1_cal = clean34 | modern_ben_c
        Xc, yc, fc = Xc[tier1_cal], yc[tier1_cal], fc[tier1_cal]
        modc = modern_ben_c[tier1_cal]
        # Clean public stage-1/2 benign snapshots are collision evidence for
        # CLEAR_ATTACK but not part of the stage-3/4 admission cohort.
        extra_m = ((cal_y == 0) & ~mod_cal & ~np.isin(cal_stage, (3, 4)))
        ev = S._tier1_eval(adapter, d["X"][tr][mask], d["y"][tr][mask], Xc, yc,
                          0.05, 0, ycal_fam=fc, modern_cal_benign=modc,
                          extra_clean_benign_X=Xcal_all[extra_m])
        tier1.views = _tier1_views_from_eval(ev)
        t1_source = "recalibrated"
    return {"threshold_source": tau_source,
            "tier1_views_source": t1_source,
            "tau_05": int(thr05), "tau_05_cal_fpr": fpr05,
            "n_cal_benign_stage12": n_ben,
            "n_cal_hard_neg_rows": n_hn,
            "n_cal_hard_neg_rows_key_source": hn_key_source,
            "tier1_views": {k: tier1.views.get(k) for k in TIER1_VIEW_KEYS}}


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
def calibrate_guarded(scores, clean_benign, modern_benign, target=0.015,
                      guard_q=0.985, guard_rule="max"):
    """Tau on clean benign, combined with a modern-benign quantile guard.

    calibrate_tau() calibrates on the CLEAN public cal benign cohort only
    (the modern cohort is excluded from the FPR cohort) and is tie-safe
    (interpolated quantile plus tie-safe index fallback, so
    clean_fpr_at_tau_clean <= target by construction) on the score's own
    grid (float scores stay float, integer scores are floored/ceiled onto
    the integer grid). ``guard_rule`` selects how the modern guard
    combines with that tie-safe clean component:

    ``guard_rule="max"`` (default; the Tier-2 heads tau_2_gbdt/tau_2_mlp):

        tau = max(tau_clean_tie_safe, guard_floor)
        guard_floor = calibrate_tau(modern_benign_scores, 1 - guard_q)

    The tie-safe guard can only RAISE tau, so clean_fpr_at_tau <= target
    always and, when guard_active (guard_floor > tau_clean),
    modern_fpr_at_tau <= guard_fpr_at_guard <= 1 - guard_q.

    ``guard_rule="min_smooth"`` (Tier-0.5 ONLY - the recall gate):

        tau = min(tau_clean_tie_safe, guard_floor_smooth)
        guard_floor_smooth = smooth_quantile(modern_benign_scores, guard_q)

    Tie-safe tau_clean can snap to a tie-block top (2384, both quantile
    neighbours inside the block: Gate-2 recall 0.594 FAIL) while the
    smooth guard point passed Gate 2 (recall 0.6542); the min-rule therefore
    caps tau_05 at the smooth guard. smooth_quantile is used ONLY for this
    guard floor on the Tier-0.5 head - never for a clean component or a
    Tier-2 head. When the guard is active it LOWERS tau below tau_clean,
    so the realized clean_fpr_at_tau may then exceed ``target``; every
    component and both realized FPRs at the final tau are recorded
    verbatim rather than bounded by assertion.
    """
    if guard_rule not in ("max", "min_smooth"):
        raise ValueError("guard_rule must be 'max' or 'min_smooth', got %r"
                         % (guard_rule,))
    s = np.asarray(scores)
    clean = np.asarray(clean_benign, dtype=bool)
    modern = np.asarray(modern_benign, dtype=bool)
    tau_clean, fpr_clean = S.calibrate_tau(s, clean, target)
    guard = guard_fpr = None
    if int(modern.sum()):
        if guard_rule == "min_smooth":
            guard = S.smooth_quantile(s[modern], guard_q)
            guard_fpr = round(float(np.mean(s[modern] > guard)), 6)
        else:
            guard, guard_fpr = S.calibrate_tau(s, modern, 1.0 - guard_q)
    if guard is None:
        tau_raw = tau_clean
    elif guard_rule == "min_smooth":
        tau_raw = min(tau_clean, guard)
    else:
        tau_raw = max(tau_clean, guard)
    tau = (tau_raw if np.issubdtype(s.dtype, np.floating) else int(tau_raw))
    if guard_rule == "min_smooth":
        rule = ("tau_05 = min(tau_clean_tie_safe, guard_floor_smooth); "
                "tau_clean_tie_safe = calibrate_tau(clean_benign, target) "
                "(tie-safe: interpolated quantile + tie-safe fallback); "
                "guard_floor_smooth = smooth_quantile(modern_benign, "
                "guard_q) (linear-interpolated order statistic, int "
                "floor, no tie snap; Tier-0.5 recall gate only; realized "
                "clean/modern FPRs at the final tau recorded verbatim)")
        scope = ("clean public cal benign cohort sets the target for "
                 "tau_clean (tie-safe, so clean_fpr_at_tau_clean <= "
                 "target); Tier-0.5 is the recall gate, so the shipped "
                 "tau_05 = min(tau_clean_tie_safe, guard_floor_smooth) "
                 "can only lower tau below tau_clean when the smooth "
                 "modern guard_floor is active, and the realized "
                 "clean_fpr_at_tau / modern_fpr_at_tau at the final tau "
                 "are recorded verbatim and may exceed the target / "
                 "1 - guard_q in that case; Tier-2 heads keep the "
                 "max-rule (guard_rule='max') and are not affected by "
                 "this min_smooth rule")
        guard_active = guard is not None and guard < tau_clean
        guard_method = "smooth_quantile (min_smooth, Tier-0.5 only)"
    else:
        rule = ("tau = max(tau_clean_tie_safe, guard_floor); "
                "tau_clean_tie_safe = calibrate_tau(clean_benign, target) "
                "and guard_floor = calibrate_tau(modern_benign, "
                "1 - guard_q) (both tie-safe: interpolated quantile + "
                "tie-safe fallback, same score grid; realized "
                "clean/modern FPRs at the final tau recorded verbatim)")
        scope = ("clean public cal benign cohort sets the target; the "
                 "modern guard can only raise tau (guard_floor, max-rule "
                 "for the Tier-2 heads); tie-safe calibrate_tau on both "
                 "components keeps clean_fpr_at_tau <= target always, "
                 "and when guard_active the modern benign FPR at tau is "
                 "<= guard_fpr_at_guard <= 1 - guard_q; the realized "
                 "clean_fpr_at_tau / modern_fpr_at_tau at the final tau "
                 "are recorded verbatim")
        guard_active = guard is not None and guard > tau_clean
        guard_method = "calibrate_tau tie-safe (max-rule)"
    return {"tau": tau, "tau_clean": tau_clean,
            "rule": rule,
            "clean_fpr_at_tau_clean": fpr_clean,
            "clean_fpr_at_tau": (round(float(np.mean(s[clean] > tau)), 6)
                                 if int(clean.sum()) else None),
            "modern_fpr_at_tau": (round(float(np.mean(s[modern] > tau)), 6)
                                  if int(modern.sum()) else None),
            "guard_floor": guard, "guard_fpr_at_guard": guard_fpr,
            "guard_q": guard_q, "guard_rule": guard_rule,
            "guard_method": guard_method,
            "guard_active": guard_active,
            "target_fpr": target,
            "target_fpr_scope": scope,
            "n_clean_benign": int(clean.sum()),
            "n_modern_benign": int(modern.sum())}


def compute_table4(dcal, dte, scores_cal, scores_test, models, hn_cal=None,
                   modern_cal=None):
    cal_y = np.asarray(dcal["y"])
    cal_stage = np.asarray(dcal["stage"])
    hn = (np.zeros(len(cal_y), dtype=bool) if hn_cal is None
          else np.asarray(hn_cal, dtype=bool))
    mod = (np.zeros(len(cal_y), dtype=bool) if modern_cal is None
           else np.asarray(modern_cal, dtype=bool))
    # Tau calibration on CLEAN public cal benign only, exactly like
    # evaluator.run (~modern_pool[ca]): the og_modern_cia cohort is
    # excluded and heldout_eval (split 3) is in the test split anyway.
    ben12, ben34, cohort_meta = _benign_tau_cohorts(cal_y, cal_stage, mod, hn)
    thr05 = int(models["tier0_5"].threshold)
    modern_ben = (cal_y == 0) & mod
    # Guarded tau_2 for BOTH Tier-2 heads: the clean stage-3/4 cohort sets
    # the FPR target (tie-safe calibrate_tau, so the realized clean FPR
    # stays <= target even on the sparse n=117 cohort) and the tie-safe
    # modern benign quantile is a floor that can only raise tau (max rule,
    # guard_rule="max" default, never lowers it; see calibrate_guarded).
    # The min_smooth rule is Tier-0.5 only and is NOT used here. The GBDT
    # value drives the cascade; the MLP value is the alternative scorer's
    # operating point and is recorded only.
    g2 = calibrate_guarded(scores_cal["og_v2_gbdt_mtd"], ben34, modern_ben,
                           target=SHIPPED_TARGET_FPR,
                           guard_q=SHIPPED_GUARD_Q)
    m2 = calibrate_guarded(scores_cal["tiny_mlp_int8"], ben34, modern_ben,
                           target=SHIPPED_TARGET_FPR,
                           guard_q=SHIPPED_GUARD_Q)
    tau2 = g2["tau"]
    tau_sum, sum_scale, fpr_sum = EB.fused_threshold(
        scores_cal, "og_v2_gbdt_mtd", ben12, S.TARGET_FPR)
    tau_tie = EB.tie_threshold(scores_cal, "og_v2_gbdt_mtd", ben12, thr05,
                               S.TARGET_FPR)
    cascade = EB.flow_cascade(dte, scores_test, models, mtd_thr=tau2,
                              mtd_thr_short=tau2, sum_thr=tau_sum,
                              sum_scale=sum_scale, tie_thr=tau_tie)
    shipped_tau2 = None
    _gbdt_model = models.get("og_v2_gbdt_mtd")
    if _gbdt_model is not None and getattr(_gbdt_model, "threshold", None) is not None:
        shipped_tau2 = int(_gbdt_model.threshold)
    else:
        _sop = ((models["tier0_5"].views or {}).get("shipped_operating_point")
                or {})
        if _sop.get("tau_2_gbdt") is not None:
            shipped_tau2 = int(_sop["tau_2_gbdt"])
    cascade["tau_2_calibration"] = {
        "tau_2": tau2, "tau_2_mlp": m2["tau"],
        # Agreement of the recomputed Table-4 tau_2 with the shipped
        # exported operating point (spec-attached models carry it either
        # as og_v2_gbdt_mtd.threshold or in the tier0_5 views'
        # shipped_operating_point; synthetic test models may carry
        # neither, recorded as None then). Shared _benign_tau_cohorts
        # makes drift impossible on identical cohorts; the full rescore
        # receipt must show True.
        "tau_2_shipped_exported": shipped_tau2,
        "tau_2_agrees_with_shipped": (
            None if shipped_tau2 is None
            else bool(shipped_tau2 == int(tau2))),
        "tau_cohorts": cohort_meta,
        # The target actually passed into calibrate_guarded (g2), not an
        # independent constant that could drift from it.
        "target_fpr": g2["target_fpr"],
        "cal_fpr_at_tau": g2["clean_fpr_at_tau"],
        "n_cal_benign_stage34": int(ben34.sum()),
        "tau_2_guarded": {"og_v2_gbdt_mtd": g2, "tiny_mlp_int8": m2},
        "n_cal_modern_benign_guard": int(modern_ben.sum()),
        "tau_sum": tau_sum, "tau_sum_cal_fpr": fpr_sum,
        "sum_scale": [round(v, 6) for v in sum_scale],
        "tau_tie": tau_tie, "n_cal_benign_stage12": int(ben12.sum()),
        "n_cal_benign_excluded_modern": int((mod & (cal_y == 0)).sum()),
        "tau_calibration_rule": g2.get("rule"),
        "target_fpr_scope": g2.get("target_fpr_scope"),
        "tau_calibration_cohort": "clean public (og_modern_cia excluded)"}
    curve = EB.flow_operating_curve(dcal, dte, scores_cal, scores_test,
                                   models, strict_tier2=True)
    return {"headline_cascade": cascade,
            "operating_curve_strict_tier2": curve}


def tier1_holdout_metrics(dte, code):
    """Tier-1 offload / escape / clear-attack FPR measured on the test split.

    These are computed from the frozen Tier-1 tree's leaf decisions on the
    rescore's own evaluation split; they are not the training-time spec
    views (which are carried verbatim elsewhere in the receipt).

    Gate 1 transparency (Phase 4B-2): the Gate-1 offload criterion (>0.15)
    is evaluated on the Tier-1-ELIGIBLE stage-3/4 cohort (flows below stage 3
    never reach Tier-1). The all-stage benign share is kept and logged
    explicitly for Rule-2 honesty, but it dilutes offload with stage-1/2
    flows and is not the Gate-1 cohort.
    """
    y = np.asarray(dte["y"])
    stage = np.asarray(dte["stage"])
    ben = y == 0
    atk = y == 1

    def _rate(mask, denom):
        return (round(float(mask.sum()) / float(denom.sum()), 6)
                if int(denom.sum()) else None)

    def block(mask):
        b = mask & ben
        a = mask & atk
        cb = (code == 1) & mask
        ca = (code == 2) & mask
        return {
            "n_rows": int(mask.sum()),
            "n_benign": int(b.sum()), "n_attack": int(a.sum()),
            "n_clear_benign_benign": int((cb & b).sum()),
            "n_clear_benign_attack": int((cb & a).sum()),
            "n_clear_attack_benign": int((ca & b).sum()),
            "n_clear_attack_attack": int((ca & a).sum()),
            "offload_benign": _rate(cb & b, b),
            "attack_escape": _rate(cb & a, a),
            "clear_attack_benign_fpr": _rate(ca & b, b),
            "clear_attack_tpr": _rate(ca & a, a)}

    out = block(np.ones(len(y), dtype=bool))
    out["source"] = "recomputed on the rescore test split from tier1_codes"
    out["by_stage"] = {str(s): block(stage == s) for s in (1, 2, 3, 4)}
    off = out["offload_benign"]
    esc = out["attack_escape"]
    out["gate1_criteria_on_test_split"] = {
        "offload_gt_0.15": (None if off is None else bool(off > 0.15)),
        "attack_escape_le_0.025": (None if esc is None
                                   else bool(esc <= 0.025))}
    # Gate-1 eligible cohort: stage-3/4 rows (Tier-1-eligible flows). The
    # offload denominator is the stage-3/4 benign rows; the escape
    # denominator is the stage-3/4 attack rows.
    elig = np.isin(stage, (3, 4))
    e = block(elig)
    e["cohort_definition"] = (
        "Tier-1-eligible stage-3/4 cohort: offload_benign denominator = "
        "test-split benign rows with stage 3 or 4; attack_escape denominator "
        "= test-split attack rows with stage 3 or 4")
    e["gate1_criteria"] = {
        "offload_gt_0.15": (None if e["offload_benign"] is None
                            else bool(e["offload_benign"] > 0.15)),
        "attack_escape_le_0.025": (None if e["attack_escape"] is None
                                   else bool(e["attack_escape"] <= 0.025)),
        "note": "Gate 1 is evaluated on this Tier-1-eligible stage-3/4 "
                "cohort, NOT on the all-stage benign share"}
    out["gate1_eligible_stage34"] = e
    out["gate1_criteria_eligible_stage34"] = {
        "offload_gt_0.15": e["gate1_criteria"]["offload_gt_0.15"],
        "attack_escape_le_0.025":
            e["gate1_criteria"]["attack_escape_le_0.025"]}
    share = out["offload_benign"]
    out["all_stage_benign_share"] = {
        "cohort_definition": "all stage-1..4 benign rows in the test split",
        "n_benign": int(ben.sum()),
        "n_clear_benign_benign": int(((code == 1) & ben).sum()),
        "offload_benign_all_stage": share,
        "all_stage_benign_share": share,
        "all_stage_benign_share_pct": (None if share is None
                                       else round(100.0 * share, 4)),
        "attack_escape_all_stage": esc,
        "note": "Rule-2 honesty: the all-stage benign share is diluted by "
                "stage-1/2 flows that never reach Tier-1 and is not the "
                "Gate-1 cohort; see gate1_eligible_stage34"}
    out["note"] = (
        "training-time spec views (offload_benign 0.2479, attack_escape 0.0, "
        "clear_attack_benign_fpr 0.0) are a carried phase-4A training view, "
        "NOT a holdout measurement; the test-split values above are the "
        "evaluated-split Tier-1 numbers. Gate 1 uses "
        "gate1_criteria_eligible_stage34 (Tier-1-eligible stage-3/4 rows); "
        "all_stage_benign_share keeps the diluted all-stage share for "
        "Rule-2 transparency.")
    return out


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
    card["tier1_holdout_metrics"] = tier1_holdout_metrics(dte, code)
    return card


def compute_table7(models, dcal, dte, n_ben, n_atk):
    return EB.eot_salt_aware(models, dcal, dte, n_ben=n_ben, n_atk=n_atk)


MAPS_H_V2 = REPO / "data_plane" / "v2" / "og_maps_v2.h"
CTL_C_V2 = REPO / "tools" / "og_v2_dataplane" / "og_v2_ctl.c"
LEGACY_TAU_MACROS = {"tau_05": "OG_V2_DEFAULT_TAU_05",
                     "tau_2": "OG_V2_DEFAULT_TAU_2",
                     "tau_2_mlp": "OG_V2_DEFAULT_TAU_2_MLP"}


def _strip_c_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


CTL_TAU_ASSIGNMENTS = {
    "tau_05": ("b->tau_05", "OG_EXPORTED_TAU_05"),
    "tau_2": ("b->tau_2", "OG_EXPORTED_TAU_2_GBDT"),
    "tau_2_mlp": ("b->tau_2_mlp", "OG_EXPORTED_TAU_2_MLP")}


def legacy_placeholders():
    """Read the legacy default tau macros from og_maps_v2.h (not literals),
    and verify og_v2_ctl.c assigns the exported macros (comments stripped)."""
    out = {}
    if MAPS_H_V2.is_file():
        text = MAPS_H_V2.read_text(encoding="utf-8")
        for key, macro in LEGACY_TAU_MACROS.items():
            m = re.search(r"#define\s+%s\s+\(?\s*(-?\d+)\s*\)?" % macro,
                          text)
            if not m:
                raise RuntimeError("%s: cannot parse %s" % (MAPS_H_V2,
                                                            macro))
            out[key] = int(m.group(1))
        out["source"] = str(MAPS_H_V2.relative_to(REPO))
    else:
        out["source"] = None
    raw_ctl = (CTL_C_V2.read_text(encoding="utf-8") if CTL_C_V2.is_file()
               else "")
    ctl = _strip_c_comments(raw_ctl)
    lines = ctl.splitlines()
    assign_lines = [ln for ln in lines
                    if re.search(r"\bb->(?:tau_05|tau_2|tau_2_mlp)\s*=", ln)]
    out["og_v2_ctl_uses_exported_tau"] = all(
        re.search(r"\b%s\s*=\s*%s\s*;" % (re.escape(lhs), rhs), ctl)
        for lhs, rhs in CTL_TAU_ASSIGNMENTS.values())
    out["og_v2_ctl_uses_legacy_default_tau"] = any(
        macro in ln for ln in assign_lines
        for macro in LEGACY_TAU_MACROS.values())
    return out


def honesty_spec_sources(t05_spec, t1_spec, specs_path):
    """Per-model unverified bullets for spec-attached vs recomputed values."""
    bullets = []
    if t05_spec:
        bullets.append(
            "Tier-0.5 threshold is the exported spec value from %s (the "
            ".bin stores weights only); used verbatim, not recomputed"
            % specs_path)
    else:
        bullets.append(
            "Tier-0.5 threshold is recalibrated from the frozen scores "
            "with the Phase 4B-3 Tier-0.5 rule tau_05 = min("
            "tau_clean_tie_safe, guard_floor_smooth): the clean component "
            "is the tie-safe calibrate_tau on clean public cal benign "
            "(sets the FPR target), and the modern guard floor is the "
            "smooth_quantile of the modern cal benign scores at guard_q, "
            "used only on this Tier-0.5 recall-gate head (Tier-2 heads "
            "keep the tie-safe max-rule); realized clean/modern FPRs at "
            "the final tau are recorded verbatim; the .bin stores weights "
            "only, using "
            "the same deterministic routines as training (no exported spec "
            "threshold attached)")
    if t1_spec:
        bullets.append(
            "Tier-1 views (leaf classes/stats) are the exported spec values "
            "from %s (the .bin stores weights only); used verbatim, not "
            "recomputed" % specs_path)
    else:
        bullets.append(
            "Tier-1 leaf views replayed from the frozen tree (no exported "
            "spec views attached: offload may differ from the live value)")
    return {"tier05_threshold_source": "spec" if t05_spec else "recalibrated",
            "tier1_views_source": "spec" if t1_spec else "recalibrated",
            "unverified_bullets": bullets}


def _sha256(path):
    p = Path(path)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


def _rebuild_tier1_views(tier1, dtr, dcal, mod, cal_y, cal_stage):
    """Rebuild Tier-1 leaf views from the FROZEN tree (zero retrain).

    Phase 4B-2 rule: the cal cohorts are the clean public stage-3/4 cal rows
    (benign + attack, so the attack-escape budgets still bind) plus the
    modern cal benign cohort (the second benign-collision cohort). Every
    CLEAR_ATTACK leaf colliding with either benign cohort is demoted to
    ESCALATE by students._tier1_eval. ``dtr`` is an optional dict
    {"X","y","stage"} holding the training-split rows (leaf-support basis);
    when omitted the cal rows are used as the support basis and that
    fallback is recorded.
    """
    adapter = _FrozenTree(tier1.trees[0])
    if dtr is not None:
        Xtr = np.asarray(dtr["X"])
        ytr = np.asarray(dtr["y"])
        stage_tr = np.asarray(dtr.get("stage", np.full(len(ytr), 3)))
        support_basis = "train_split"
    else:
        Xtr = np.asarray(dcal["X"])
        ytr = np.asarray(cal_y)
        stage_tr = np.asarray(cal_stage)
        support_basis = "dcal_fallback"
    m34 = np.isin(stage_tr, (3, 4))
    mask = m34 if int(m34.sum()) >= 100 else np.ones(len(ytr), dtype=bool)
    clean34 = np.isin(cal_stage, (3, 4)) & ~mod
    if int(clean34.sum()) < 20:
        clean34 = ~mod
    modern_ben = mod & (cal_y == 0)
    tier1_cal = clean34 | modern_ben
    Xall = np.asarray(dcal["X"])
    Xc = Xall[tier1_cal]
    yc = np.asarray(cal_y)[tier1_cal]
    fam = dcal.get("fam") if isinstance(dcal, dict) else None
    fc = np.asarray(fam)[tier1_cal] if fam is not None else None
    modc = modern_ben[tier1_cal]
    # Clean public stage-1/2 benign snapshots are collision evidence for
    # CLEAR_ATTACK only (they never reach Tier-1 in the kernel); the
    # admission/escape/offload cohort stays the stage-3/4 rows above.
    extra_m = ((cal_y == 0) & ~mod & ~np.isin(cal_stage, (3, 4)))
    ev = S._tier1_eval(adapter, Xtr[mask], ytr[mask], Xc, yc, 0.05, 0,
                       ycal_fam=fc, modern_cal_benign=modc,
                       extra_clean_benign_X=Xall[extra_m])
    old_views = dict(tier1.views or {})
    kept = {k: old_views[k] for k in
            ("min_samples_leaf", "attack_weight") if k in old_views}
    cohort = ("clean_public_stage34 + modern_cal_benign (CLEAR_ATTACK "
              "collision evidence also includes clean public stage-1/2 "
              "benign snapshots)")
    views = dict(kept)
    views.update(_tier1_views_from_eval(
        ev, {"cal_cohort": cohort,
             "train_support_basis": support_basis,
             "n_tier1_cal_rows": int(tier1_cal.sum()),
             "n_tier1_cal_clean_public_stage34_rows": int(clean34.sum()),
             "n_tier1_cal_modern_benign_rows": int(modern_ben.sum()),
             "n_tier1_extra_clean_benign_collision_rows": int(extra_m.sum())}))
    tier1.views = views
    return {"views": {k: views.get(k) for k in TIER1_VIEW_KEYS},
            "clear_attack_rule": TIER1_CLEAR_ATTACK_RULE,
            "cal_cohort": cohort,
            "train_support_basis": support_basis,
            "n_tier1_cal_rows": int(tier1_cal.sum()),
            "n_tier1_cal_clean_public_stage34_rows": int(clean34.sum()),
            "n_tier1_cal_modern_benign_rows": int(modern_ben.sum()),
            "n_tier1_extra_clean_benign_collision_rows": int(extra_m.sum())}


def recalibrate_and_export(models, scores_cal, dcal, models_dir, header_out,
                           out_path, target=SHIPPED_TARGET_FPR,
                           guard_q=SHIPPED_GUARD_Q, dtr=None):
    """Recalibrate the shipped operating point on cal and re-export.

    The OGM2 weights are untouched (load_frozen_models already asserted the
    byte-exact round trip), so this is a threshold/views re-export, never a
    retrain. The same guarded calibration feeds Table 4's headline, so the
    shipped header and the rescore receipt cannot drift apart: Tier-0.5
    uses the min_smooth rule (tau_05 = min(tau_clean_tie_safe,
    guard_floor_smooth), recall gate only) while both Tier-2 heads keep
    the tie-safe max-rule. Tier-1 views are rebuilt from the frozen tree with
    the Phase 4B-2 zero-benign-collision CLEAR_ATTACK rule and persisted by
    export_models (the Phase 4B-1 spec-attached views are overridden).
    """
    cal_y = np.asarray(dcal["y"])
    cal_stage = np.asarray(dcal["stage"])
    mod = EV.dataset_mask(dcal, H.MODERN_DATASET_ID)
    ben12, ben34, cohort_meta = _benign_tau_cohorts(cal_y, cal_stage, mod)
    modern_ben = (cal_y == 0) & mod
    if int(ben12.sum()) < 20 or int(ben34.sum()) < 20:
        raise SystemExit("calibration cohorts too small: ben12=%d ben34=%d"
                         % (int(ben12.sum()), int(ben34.sum())))
    # Tier-0.5 is the recall gate: min-rule against the SMOOTH modern
    # guard (smooth_quantile here only), so a tie-block-top snap in the
    # tie-safe clean component (2384) cannot pin tau_05 above the smooth
    # guard point. Tier-2 heads keep the tie-safe max-rule (default).
    g05 = calibrate_guarded(scores_cal["tier0_5"], ben12, modern_ben,
                            target, guard_q, guard_rule="min_smooth")
    g2 = calibrate_guarded(scores_cal["og_v2_gbdt_mtd"], ben34, modern_ben,
                           target, guard_q)
    m2 = calibrate_guarded(scores_cal["tiny_mlp_int8"], ben34, modern_ben,
                           target, guard_q)
    t05 = models["tier0_5"]
    views = dict(t05.views or {})
    hn = dict(views.get("hard_neg_upweight") or {})
    hn["n_cal_hard_neg_rows"] = 0  # modern cohort never sets tau
    hn.pop("n_cal_benign_rows_in_tau", None)
    views.update({
        "threshold": g05["tau"], "tau_05": g05["tau"],
        "target_fpr": target, "guard_q": guard_q,
        "target_fpr_scope": g05["target_fpr_scope"],
        "cal_fpr_at_tau": g05["clean_fpr_at_tau"],
        "clean_fpr_at_tau_clean": g05["clean_fpr_at_tau_clean"],
        "tau_clean": g05["tau_clean"],
        "guard_floor": g05["guard_floor"],
        "guard_floor_method": g05["guard_method"],
        "guard_rule": g05["guard_rule"],
        "guard_active": g05["guard_active"],
        "modern_fpr_at_tau": g05["modern_fpr_at_tau"],
        "n_cal_benign": g05["n_clean_benign"],
        "hard_neg_upweight": hn,
        "shipped_operating_point": {
            "tau_05": g05["tau"], "tau_2_gbdt": g2["tau"],
            "tau_2_mlp": m2["tau"], "target_fpr": target,
            "guard_q": guard_q,
            "rule": "tau_05 = min(calibrate_tau_tie_safe(clean cal benign, "
                    "target), smooth_quantile(modern cal benign, "
                    "guard_q)) for the Tier-0.5 recall gate only; "
                    "tau_2_gbdt / tau_2_mlp = max(calibrate_tau_tie_safe("
                    "clean cal benign, target), calibrate_tau_tie_safe("
                    "modern cal benign, 1 - guard_q)); calibrate_tau is "
                    "tie-safe (interpolated quantile + tie-safe fallback; "
                    "integer floored/ceiled, float preserved) for every "
                    "clean component and Tier-2 guard, and smooth_quantile "
                    "(linear-interpolated order statistic, int floor, no "
                    "tie snap) is used ONLY for the Tier-0.5 modern guard "
                    "floor; the realized clean/modern FPRs at each final "
                    "tau are recorded verbatim",
            "tier0_5": g05, "tier2_gbdt": g2, "tier2_mlp": m2}})
    t05.views = views
    t05.threshold = g05["tau"]
    models["tiny_mlp_int8"].threshold = m2["tau"]
    # Tier-1 views: rebuild from the frozen tree under the Phase 4B-2 rule
    # (zero benign collisions across clean stage-3/4 + modern cal benign) and
    # override any Phase-4B-1 spec views that were attached verbatim.
    tier1_rebuild = _rebuild_tier1_views(
        models["tier1_eps05"], dtr, dcal, mod, cal_y, cal_stage)
    thresholds = {"tau_05": g05["tau"], "tau_2_gbdt": g2["tau"],
                  "tau_2_mlp": m2["tau"]}
    specs_path = Path(models_dir) / "og_models_v2_specs.json"
    header_path = (Path(header_out) if header_out
                   else Path(models_dir) / "og_models_v2_exported.h")
    before = {"header": _sha256(header_path), "specs": _sha256(specs_path)}
    exported = EV.export_models(models, models_dir, thresholds,
                                header_path=header_path)
    after = {"header": _sha256(header_path), "specs": _sha256(specs_path)}
    artifact_hashes = {
        "header_path": str(header_path), "specs_path": str(specs_path),
        "sha256_before": before, "sha256_after": after,
        "unchanged": before == after}
    receipt = {
        "schema": "orthoguard-v2-phase4b1-recalibration/1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "command": " ".join([sys.executable] + sys.argv),
        "weights": "untouched OGM2 (byte-exact round trip verified at load)",
        "thresholds": thresholds,
        "target_fpr": target, "guard_q": guard_q,
        "cohorts": {"clean_stage12_benign": int(ben12.sum()),
                    "clean_stage34_benign": int(ben34.sum()),
                    "modern_cal_benign": int(modern_ben.sum())},
        "tau_cohorts": cohort_meta,
        "tier0_5": g05, "tier2_gbdt": g2, "tier2_mlp": m2,
        "tier1_views_rebuilt": tier1_rebuild,
        "legacy_placeholders": legacy_placeholders(),
        "artifact_hashes": artifact_hashes,
        "exported_models": exported,
        "header_out": str(header_out) if header_out else None}
    op = Path(out_path)
    op.parent.mkdir(parents=True, exist_ok=True)
    op.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                  encoding="utf-8")
    return receipt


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


def frozen_cross_check(table4, table6, thr, smoke, models=None):
    """Compare against the frozen receipt and the exported spec.

    The frozen receipt documents the ORIGINAL phase-2 run; the spec carries
    the CURRENT exported operating point. Only rows tied at a threshold can
    cross when tau moves by one integer score unit, so a |delta| <= 1 on
    tau_05 is classified as a rounded-threshold row-crossing delta; anything
    larger is a real operating-point change and is reported as such.
    """
    if not FROZEN_RECEIPT.exists():
        return {"skipped": "frozen receipt missing: %s" % FROZEN_RECEIPT}
    old = json.loads(FROZEN_RECEIPT.read_text(encoding="utf-8"))
    oc = old["phase2c_end_to_end_flow_cascade"]
    om = old["phase2c_modern_holdout_scorecard"]["dns_tunnel_vs_cdn"]
    o05row = old["phase2c_fpr_operating_curve"]["target_0.5pct"]["models"]
    old_off = old["pillar4_tier1_offload_escape"]["tier1_eps05"][
        "offload_benign"]
    # thr["tier1_views"] is the exported-spec echo (threshold_source="spec");
    # it is NOT a rescore measurement. The measured test-split Tier-1
    # numbers live in table6_modern_scorecard.tier1_holdout_metrics.
    # A value is labeled "spec" only when it really was reattached from the
    # specs file; otherwise the field stays None instead of echoing a
    # recalibrated value as if it were the exported one.
    spec_tau = spec_off = None
    if models:
        t05 = models["tier0_5"]
        if "threshold" in getattr(t05, "spec_fields", frozenset()):
            spec_tau = int(t05.threshold)
        t1 = models["tier1_eps05"]
        if "views" in getattr(t1, "spec_fields", frozenset()):
            spec_off = (t1.views or {}).get("offload_benign")
    frozen_tau = oc["thresholds"]["tau_05"]
    tau_delta = frozen_tau - thr["tau_05"]
    new = {
        "tau_05": {"frozen": frozen_tau, "spec": spec_tau,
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
        "tier1_offload_frozen": old_off,
        "tier1_offload_spec_echo": spec_off,
        "tier1_holdout_source": ("table6_modern_scorecard."
                                 "tier1_holdout_metrics")}
    for name, row in table4["operating_curve_strict_tier2"].get(
            "target_0.5pct", {}).get("models", {}).items():
        # setdefault (not .get()): a curve model outside the seeded three
        # must still land in the receipt instead of mutating a temporary.
        slot = new["short_flow_recall_at_0.5pct"].setdefault(
            name, {"frozen": (o05row.get(name, {}) or {}).get(
                "short_flow_recall")})
        slot["rescore_strict_tier2"] = row["short_flow_recall"]
    off_delta = (None if old_off is None or spec_off is None
                 else round(old_off - spec_off, 4))
    new["deltas"] = {
        "tau_05_frozen_minus_rescore": tau_delta,
        "tau_05_frozen_minus_spec": (None if spec_tau is None
                                     else frozen_tau - spec_tau),
        "tau_05_spec_minus_rescore": (None if spec_tau is None
                                      else spec_tau - thr["tau_05"]),
        "tier1_offload_frozen_minus_spec_echo": off_delta}
    new["rounded_threshold_row_crossing"] = {
        "allowed": abs(tau_delta) <= 1,
        "tau_05_delta": tau_delta,
        "note": "a +/-1 score-unit shift moves only rows tied at the cut; "
                "larger deltas are real operating-point changes"}
    exact = not smoke.get("is_smoke_run", False)
    new["expected_to_match"] = exact
    new["note"] = (
        "this run is a smoke run, so only the direction of the fixes is "
        "checked" if not exact else
        "full-corpus run with threshold_source=%s: the rescore reproduces "
        "the %s operating point; frozen-receipt deltas are reported above"
        % (thr.get("threshold_source"),
           "exported spec" if thr.get("threshold_source") == "spec"
           else "recalibrated values"))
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
    ap.add_argument("--specs", default=None,
                    help="og_models_v2_specs.json to reattach thresholds/"
                         "views (default: "
                         "<models-dir>/og_models_v2_specs.json)")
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
    ap.add_argument("--recalibrate-models", action="store_true",
                    help="recalibrate the shipped operating point on cal and "
                         "re-export .bin/specs/header (no retrain)")
    ap.add_argument("--header-out", default=None,
                    help="also write the generated header here (e.g. "
                         "common/og_models_v2_exported.h)")
    ap.add_argument("--parity-rows", type=int, default=64,
                    help="rows per model for the C-parity block (0 skips)")
    ap.add_argument("--parity-csv", default=None,
                    help="keep the parity rows CSV at this path")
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
    specs_path = (Path(a.specs) if a.specs
                  else Path(a.models_dir) / "og_models_v2_specs.json")
    specs_attach = attach_specs(models, specs_path)
    modern_hn_cal = EV.modern_hard_negative_mask(d)[ca]
    modern_pool_cal = EV.dataset_mask(d, H.MODERN_DATASET_ID)[ca]
    thr = calibrate_frozen(models["tier0_5"], models["tier1_eps05"],
                          d, tr, ca, hard_neg_cal=modern_hn_cal,
                          modern_cal=modern_pool_cal)
    print("tau_05=%d tier1_offload=%s (%.1fs)"
          % (thr["tau_05"], thr["tier1_views"]["offload_benign"],
             time.time() - t0), flush=True)
    score_models = {k: models[k] for k in
                    ("tier0_5", "tier1_eps05", "og_v2_gbdt_mtd",
                     "og_v2_nomtd", "tiny_mlp_int8", "vanilla", "advtrain",
                     "static_gbdt")}
    scores_cal = EV.score_all(score_models, dcal["X"])
    if a.recalibrate_models:
        dtr = {"X": d["X"][tr], "y": d["y"][tr], "stage": d["stage"][tr],
               "fam": d["fam"][tr]}
        rec = recalibrate_and_export(
            models, scores_cal, dcal, Path(a.models_dir), a.header_out,
            a.out, dtr=dtr)
        print("recalibrated %s (%.1fs)"
              % (rec["thresholds"], time.time() - t0), flush=True)
        return 0
    scores_test = EV.score_all(score_models, dte["X"])
    print("scored (%.1fs)" % (time.time() - t0), flush=True)
    parity = {"skipped": "C evaluator not built"}
    if OG_EVAL.exists() and a.parity_rows:
        n_par = min(a.parity_rows, len(dte["y"]))
        with tempfile.TemporaryDirectory(prefix="og_rescore_parity_") as wd:
            parity = {"models": EV.parity_check(
                          models, dte, n_par, wd,
                          csv_keep=(Path(a.parity_csv)
                                    if a.parity_csv else None)),
                      "rows_per_model": n_par,
                      "c_evaluator": str(OG_EVAL)}
    table4 = compute_table4(dcal, dte, scores_cal, scores_test, models,
                            hn_cal=modern_hn_cal,
                            modern_cal=modern_pool_cal)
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
            "specs": str(specs_path),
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
                "mlp": "byte-exact round trip"},
            "recalibrated_not_retrained": thr,
            "specs_reattach": specs_attach,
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
                      "min-of-N statistic"},
            {"id": "BUG4", "file": "control_plane/v2/distill/evaluator.py",
             "function": "export_models",
             "before": "the export wrote .bin files + a C header only; the "
                       "OGM2 container stores weights but not thresholds/"
                       "views, so the frozen rescore had to re-derive the "
                       "Tier-1 leaf classes (a subsampled cal split can "
                       "admit no leaf and report an offload of 0.0)",
             "after": "og_models_v2_specs.json is written via export."
                      "write_specs (views included) and the rescore uses "
                      "the spec threshold/views VERBATIM (threshold_source="
                      "spec); recalibration on clean public cal quantiles "
                      "(og_modern_cia excluded) remains only the no-specs "
                      "fallback"}],
        "table4_flow_cascade_and_operating_curve": table4,
        "table6_modern_scorecard": table6,
        "table7_eot_salt_aware": table7,
        "consistency_checks": checks,
        "frozen_receipt_cross_check": frozen_cross_check(
            table4, table6, thr, smoke_tag, models=models),
        "honesty_list": {
            "verified": [
                "OGM2 .bin GBDT and int8 MLP models parsed and "
                "re-serialized byte-exactly",
                "all model-score-derived rates/metrics are computed by this "
                "script from the frozen models on the real corpus shards; "
                "spec-attached threshold/views are used verbatim where "
                "attached (the source of each is recorded in "
                "frozen_model_load.recalibrated_not_retrained and listed "
                "under unverified_or_mock); test-split Tier-1 offload/"
                "escape/FPR are recomputed in table6.tier1_holdout_metrics"]
            + (["C-reference integer parity of every loaded .bin model"]
               if OG_EVAL.exists() else []),
            "unverified_or_mock": [
                "the frozen receipt documents the ORIGINAL phase-2 run: "
                "tau_05 is taken from the exported spec and tau_2 is "
                "recalibrated on the rebuilt cal split, so equality with "
                "that receipt holds only if the models were not retrained "
                "(the deltas are reported in frozen_receipt_cross_check)"]
            + honesty_spec_sources(
                thr.get("threshold_source") == "spec",
                thr.get("tier1_views_source") == "spec",
                specs_path)["unverified_bullets"],
            "not_done_or_blocked": [
                "kernel/XDP execution (owned by the primary agent; no "
                "NetNS/XDP mutation is performed by this worker)"]
            + (["full 1.02M-row corpus rescore (smoke run only, by dispatch "
                "instruction)"] if (a.smoke_rows or a.smoke_shards) else [])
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
