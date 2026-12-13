#!/usr/bin/env python3
"""Phase 7C trainer unit tests (T1b).

Unit mode only (``--mode unit``): prints one JSON object
``{"unit": {..., "pass": bool}}`` and exits 0 iff every check passes,
1 otherwise. Stdlib + numpy; importing this module has no side
effects. Sibling style after ``test_phase7b_dataplane.py`` /
``test_phase3_trainer.py``. Binaries ``data_plane/c_og_eval`` /
``data_plane/c_tree_eval`` are expected on disk (primary builds them
first); a missing binary, or a ``c_tree_eval`` binary without the
additive 18-feature v2 mode (detected by trying a v2-header flows
file, see ``single_tree_parity.v2_mode_probe``), fails loudly.

Checks:

1. ``gini_fuzz`` -- 200 seeded fuzz cases over
   ``ortho_trainer._best_split`` (which exercises the nested
   ``_gini_arr`` path), with 10x-scaled perturbed sample weights in
   a quarter of cases, label-noise flips up to 50%, and
   ``eps_scale`` in {0, 1, 5}. Direct ``_gini`` /
   ``_gini_from_counts`` calls (including negative and over-total
   counts, which the clamping in those helpers must absorb) must
   stay in [0, 0.5]; every returned split score/gain must be finite
   and no returned gain may be negative.

2. ``feature_disjointness`` -- VIEW0_PAYLOAD / VIEW1_TEMPORAL /
   VIEW2_BIDIR pairwise disjoint with union 0..17; VIEW2_UNIDIR
   disjoint from VIEW0/VIEW1; ``_expert_subsets()`` returns exactly
   those views for bidir True/False; TIER1_ALLOWED_FEATURES ==
   [0..11, 13, 14] and disjoint from {12, 15, 16, 17}.

3. ``tier1_robust_demotion`` -- one-sided robust tier1 demotion in
   ``OrthoGuardTrainer.calibrate``. Synthetic geometry (constant
   per cluster; train and calibration sets are generated
   independently with seeded row shuffles; all non-listed features
   are fixed template values: win_pkt_len_span=40,
   win_small_pkt_cnt=0, ewma_iat_us=500, win_min_iat_us=400,
   win_max_iat_us=600, win_iat_span_us=200,
   handshake_rtt_us=20000, win_psh_cnt=2, win_ack_cnt=8,
   win_srv_pkts=10, win_srv_bytes=15000,
   win_asym_ratio_x100=150; win_min_pkt_len=ewma-20,
   win_max_pkt_len=ewma+20, win_bytes=ewma*win_pkts):
     * benign-safe cluster x200: ewma_pkt_len=800,
       win_duration_us=5000 (short), win_pkts=30
       (win_bytes=24000);
     * benign-vulnerable cluster x40: ewma_pkt_len=800,
       win_duration_us=5000 (short), win_pkts=10
       (win_bytes=8000);
     * far attack cluster x20: ewma_pkt_len=40 (small),
       win_duration_us=100000 (long), win_pkts=10;
     * adjacent attack cluster x140: ewma_pkt_len=180 (near the
       benign boundary), win_duration_us=5000 (benign-looking
       short), win_pkts=10. Under the deterministic len padding
       (+256: ewma 180->436, win_bytes 1800->4360) these copies
       cross the ewma/win_bytes split into the vulnerable benign
       leaf, but win_pkts=10 keeps them out of the safe leaf
       (win_pkts=30).
   The trainer is fit on the train split and calibrated on the
   calibration split; the test asserts a leaf is demoted
   (demoted_leaves non-empty), overall_perturbed_tier1_escape
   <= 0.05, and a pure benign leaf remains CLEAR_BENIGN in the
   effective (post-calibration) labels of the routed calibration
   rows, while a demoted leaf is clean-pure benign yet receives
   >5% of perturbed attack copies.

4. ``consensus_parity`` -- Python-vs-C parity for c_og_eval over
   OG-Bidir (30/10), OG-Unidir (30/10, expert-2 tree restricted to
   VIEW2_UNIDIR features) and NoMTD (10/10): hand-authored tiny
   tier1/tier2 trees exported in c_og_eval CSV format, 1000 seeded
   random v2-range feature vectors per configuration (same vectors
   for every configuration), Python reference via
   ``eval_tier1_nodes`` / ``eval_tier2_all``, asserting 0
   mismatches on all four output columns per configuration.

5. ``single_tree_parity`` -- Python-vs-C parity for c_tree_eval:
   a direct v2-mode probe (feature_id 17 split over a v2-header
   flows file; a legacy-only binary fails this loudly), three
   ``train_single_tree`` depth-8 configurations exported via
   ``export_single_tree_csv`` and evaluated in 18-feature v2 mode
   on 1000 random vectors each (Vanilla-style: allowed features
   0..11, not robust, lam=0; AdvTrain-style: same but trained on
   clean rows plus ``perturbed_attack_copies`` of the attacks;
   CostAware-Static-style: all 18 features, robust, lam=1.5 --
   asserted to actually split on a feature id > 11), plus a
   legacy-mode smoke case (12 legacy feature columns) that must
   keep parsing byte-identically.
"""

import argparse
import csv
import inspect
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ortho_trainer as ot  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
DATA_PLANE = REPO / "data_plane"

SEED_GINI = 20261213
SEED_CONSENSUS = 20261214
SEED_SINGLE_VECTORS = 20261215

FEATURES18 = list(ot.FEATURE_NAMES)
FEATURES12 = [
    "pkt_count", "byte_count", "mean_pkt_len", "min_pkt_len",
    "max_pkt_len", "duration_us", "mean_iat_us", "min_iat_us",
    "max_iat_us", "syn_cnt", "psh_cnt", "ack_cnt",
]

# Plausible v2 schema ranges (inclusive) per feature id 0..17, used
# for the random parity vectors. Vectors are parity probes only;
# cross-feature physical consistency is not required.
FEATURE_RANGES_V2 = [
    (0, 30000),      # 0 win_bytes
    (0, 1600),       # 1 ewma_pkt_len
    (0, 1500),       # 2 win_min_pkt_len
    (0, 1600),       # 3 win_max_pkt_len
    (0, 1600),       # 4 win_pkt_len_span
    (0, 32),         # 5 win_small_pkt_cnt
    (0, 32),         # 6 win_pkts
    (0, 2000000),    # 7 win_duration_us
    (0, 200000),     # 8 ewma_iat_us
    (0, 200000),     # 9 win_min_iat_us
    (0, 200000),     # 10 win_max_iat_us
    (0, 200000),     # 11 win_iat_span_us
    (0, 500000),     # 12 handshake_rtt_us
    (0, 32),         # 13 win_psh_cnt
    (0, 32),         # 14 win_ack_cnt
    (0, 32),         # 15 win_srv_pkts
    (0, 500000),     # 16 win_srv_bytes
    (0, 10000),      # 17 win_asym_ratio_x100
]

TIER1_HEADER = ["node_id", "feature_id", "is_leaf", "leaf_class",
                "left_child", "right_child", "threshold"]
TIER2_HEADER = ["expert_id", "node_id", "feature_id", "is_leaf",
                "leaf_class", "leaf_score", "left_child",
                "right_child", "threshold"]


def _resolve_binary(stem, override):
    if override:
        return Path(override)
    plain = DATA_PLANE / stem
    exe = DATA_PLANE / (stem + ".exe")
    if sys.platform.startswith("win"):
        if exe.is_file():
            return exe
        return plain
    if plain.is_file():
        return plain
    if exe.is_file():
        return exe
    return plain


def _wsl_path(path):
    """C:\\a\\b -> /mnt/c/a/b (for invoking ELF binaries via wsl.exe)."""
    text = str(path)
    if len(text) >= 2 and text[1] == ":":
        rest = text[2:].replace("\\", "/")
        return "/mnt/%s%s" % (text[0].lower(), rest)
    return text.replace("\\", "/")


def _run_binary(binary, args, timeout=180):
    """Run a userspace binary read-only; all paths are in temp dirs."""
    args = [str(a) for a in args]
    if sys.platform.startswith("win") and binary.suffix.lower() != ".exe":
        def _translate(arg):
            if re.match(r"^[A-Za-z]:", arg) or "\\" in arg:
                return _wsl_path(Path(arg))
            return arg
        cmd = ["wsl.exe", "-e", _wsl_path(binary)]
        cmd += [_translate(a) for a in args]
    else:
        cmd = [str(binary)] + args
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout)


def _write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)
    return path


def _missing_binary_error(binary):
    return ("binary missing at %s (primary builds data_plane "
            "binaries first)" % binary)


def _random_vectors(n, seed):
    rng = np.random.default_rng(int(seed))
    cols = [rng.integers(lo, hi + 1, size=int(n))
            for (lo, hi) in FEATURE_RANGES_V2]
    return np.stack(cols, axis=1).astype(np.int64)


# ---------------------------------------------------------------- gini

def _gini_fuzz_unit():
    rng = np.random.default_rng(SEED_GINI)
    cases = 200
    direct_checks = 0
    gini_violations = 0
    gini_min = None
    gini_max = None
    splits_returned = 0
    negative_gains = 0
    nonfinite = 0
    min_gain = None

    def _track_gini(g):
        nonlocal gini_violations, gini_min, gini_max, direct_checks
        direct_checks += 1
        gv = float(g)
        if gini_min is None or gv < gini_min:
            gini_min = gv
        if gini_max is None or gv > gini_max:
            gini_max = gv
        if not (0.0 <= gv <= 0.5) or not np.isfinite(gv):
            gini_violations += 1

    for i in range(cases):
        n = int(rng.integers(20, 121))
        X = np.stack([rng.integers(lo, hi + 1, size=n)
                      for (lo, hi) in FEATURE_RANGES_V2],
                     axis=1).astype(np.int64)
        p_atk = float(rng.random())
        y = (rng.random(n) < p_atk).astype(np.int64)
        noise = float(rng.random() * 0.5)
        flip = rng.random(n) < noise
        y = np.where(flip, 1 - y, y)
        # Every fourth case: 10x-scaled ("perturbed count") weights.
        w = rng.uniform(0.5, 1.5, n) * (10.0 if i % 4 == 0 else 1.0)
        eps_scale = [0, 1, 5][i % 3]
        robust = (i % 2 == 0)
        a_cnt = int(rng.integers(-50, 500))
        b_cnt = int(rng.integers(-50, 500))
        _track_gini(ot._gini_from_counts(a_cnt, b_cnt))
        _track_gini(ot._gini_from_counts(
            (int(rng.integers(0, 1000)), int(rng.integers(0, 1000)))))
        _track_gini(ot._gini(max(a_cnt, 0) + max(b_cnt, 0), b_cnt))
        best = ot._best_split(X, y, list(range(18)), 1.5, robust, 5,
                              sample_weight=w, eps_scale=eps_scale)
        if best is not None:
            splits_returned += 1
            score, gain = float(best[0]), float(best[1])
            if not (np.isfinite(score) and np.isfinite(gain)):
                nonfinite += 1
            if gain < 0:
                negative_gains += 1
            if min_gain is None or gain < min_gain:
                min_gain = gain
    ok = bool(cases == 200 and gini_violations == 0 and nonfinite == 0
              and negative_gains == 0 and splits_returned > 0
              and direct_checks == cases * 3)
    return {"cases": int(cases),
            "direct_gini_checks": int(direct_checks),
            "gini_violations": int(gini_violations),
            "observed_gini_min": gini_min,
            "observed_gini_max": gini_max,
            "splits_returned": int(splits_returned),
            "negative_gain_count": int(negative_gains),
            "nonfinite_count": int(nonfinite),
            "min_returned_gain": min_gain,
            "eps_scales_used": [0, 1, 5],
            "pass": ok}


# ------------------------------------------------------- disjointness

def _feature_disjointness_unit():
    v0 = list(ot.VIEW0_PAYLOAD)
    v1 = list(ot.VIEW1_TEMPORAL)
    v2b = list(ot.VIEW2_BIDIR)
    v2u = list(ot.VIEW2_UNIDIR)
    s0, s1, s2 = set(v0), set(v1), set(v2b)
    pairwise = bool(not (s0 & s1) and not (s0 & s2) and not (s1 & s2))
    union = s0 | s1 | s2
    unidir_disjoint = bool(not (set(v2u) & s0) and not (set(v2u) & s1))
    subs_bidir = ot.OrthoGuardTrainer(bidir=True)._expert_subsets()
    subs_unidir = ot.OrthoGuardTrainer(bidir=False)._expert_subsets()
    subsets_ok = bool(subs_bidir == [v0, v1, v2b]
                      and subs_unidir == [v0, v1, v2u])
    tier1 = list(ot.TIER1_ALLOWED_FEATURES)
    tier1_ok = bool(tier1 == list(range(0, 12)) + [13, 14]
                    and not (set(tier1) & {12, 15, 16, 17}))
    ok = bool(pairwise and union == set(range(18)) and len(union) == 18
              and unidir_disjoint and subsets_ok and tier1_ok)
    return {"view0": v0, "view1": v1, "view2_bidir": v2b,
            "view2_unidir": v2u,
            "pairwise_disjoint_bidir": pairwise,
            "union_bidir": sorted(union), "union_size": len(union),
            "unidir_disjoint_from_v0_v1": unidir_disjoint,
            "expert_subsets_match": subsets_ok,
            "tier1_allowed": tier1, "tier1_allowed_ok": tier1_ok,
            "pass": ok}


# ------------------------------------------------- tier1 robust demotion

def _make_tier1_cluster_data(seed):
    """Constant-per-cluster rows (see module docstring for the full
    geometry), shuffled with a seeded RNG."""
    rng = np.random.default_rng(int(seed))
    rows = []
    y = []
    fam = []

    def _add(count, ewma, pkts, label, fam_name, duration):
        base = np.array([
            ewma * pkts, ewma, max(40, ewma - 20), ewma + 20, 40, 0,
            pkts, duration, 500, 400, 600, 200, 20000, 2, 8, 10,
            15000, 150], dtype=np.int64)
        for _ in range(int(count)):
            rows.append(base.copy())
            y.append(int(label))
            fam.append(fam_name)

    _add(200, 800, 30, 0, "benign_normal", 5000)    # benign-safe
    _add(40, 800, 10, 0, "benign_normal", 5000)     # benign-vulnerable
    _add(20, 40, 10, 1, "http_flood", 100000)       # far attack
    _add(140, 180, 10, 1, "http_flood", 5000)       # adjacent attack
    X = np.array(rows, dtype=np.int64)
    yarr = np.array(y, dtype=np.int64)
    idx = rng.permutation(len(yarr))
    return X[idx], yarr[idx], [fam[int(i)] for i in idx]


def _tier1_robust_demotion_unit():
    Xtr, ytr, ftr = _make_tier1_cluster_data(7001)
    Xc, yc, fc = _make_tier1_cluster_data(7002)
    trainer = ot.OrthoGuardTrainer(bidir=True, mtd=True, eps_t1=1.0,
                                   leaf_escape_budget=0.05)
    trainer.fit(Xtr, ytr, families=ftr)
    cal = trainer.calibrate(Xc, yc, fc)

    leaf_ids = [i for i, nd in enumerate(trainer.tier1_nodes)
                if int(nd.get("is_leaf", 0))]
    effective = {int(i): int(trainer.tier1_nodes[i]["leaf_class"])
                 for i in leaf_ids}
    demoted = [int(v) for v in cal.get("demoted_leaves", [])]
    overall = float(cal.get("overall_perturbed_tier1_escape", 1.0))
    escape_rates = {int(k): float(v)
                    for k, v in cal.get("leaf_escape_rates", {}).items()}

    clean_counts = {}
    for row, yy in zip(Xc, yc):
        lid = int(ot._tier1_leaf_id(trainer.tier1_nodes, row))
        clean_counts.setdefault(lid, Counter())[int(yy)] += 1
    perturbed = ot.perturbed_attack_copies(Xc[yc == 1])
    pert_counts = Counter()
    for row in perturbed:
        pert_counts[int(ot._tier1_leaf_id(trainer.tier1_nodes, row))] += 1
    pert_total = int(len(perturbed))

    def _clean_pure_benign(lid):
        c = clean_counts.get(int(lid), Counter())
        return bool(c.get(0, 0) >= 20 and c.get(1, 0) == 0)

    safe_leaves = [lid for lid in leaf_ids
                   if effective.get(lid) == 0 and _clean_pure_benign(lid)]
    demoted_verified = [
        lid for lid in demoted
        if _clean_pure_benign(lid)
        and pert_total > 0
        and (pert_counts.get(int(lid), 0) / float(pert_total)) > 0.05]

    params = list(inspect.signature(
        ot.OrthoGuardTrainer.calibrate).parameters.keys())
    sig_ok = bool({"X_cal", "y_cal", "fam_cal"}.issubset(set(params))
                  and sum(1 for p in params if "cal" in p) >= 3)

    ok = bool(demoted and overall <= 0.05 and safe_leaves
              and demoted_verified and sig_ok
              and float(trainer.leaf_escape_budget) == 0.05)
    return {"train_rows": int(len(ytr)), "cal_rows": int(len(yc)),
            "tier1_nodes": int(len(trainer.tier1_nodes)),
            "effective_leaf_labels": {str(k): int(v)
                                      for k, v in effective.items()},
            "demoted_leaves": demoted,
            "demoted_verified": demoted_verified,
            "safe_clear_benign_leaves": [int(v) for v in safe_leaves],
            "overall_perturbed_tier1_escape": overall,
            "leaf_escape_rates": {str(k): float(v)
                                  for k, v in escape_rates.items()},
            "perturbed_copies_total": pert_total,
            "perturbed_into_demoted": {
                str(int(lid)): int(pert_counts.get(int(lid), 0))
                for lid in demoted},
            "feasible_tier1": bool(cal.get("feasible_tier1")),
            "calibrate_params": params,
            "calibrate_signature_ok": sig_ok,
            "pass": ok}


# ------------------------------------------------------- consensus parity

def _leaf(cls, score):
    return {"feature_id": 0, "is_leaf": 1, "leaf_class": int(cls),
            "leaf_score": int(score), "left_child": 0,
            "right_child": 0, "threshold": 0}


def _internal(fid, thr, left, right):
    return {"feature_id": int(fid), "is_leaf": 0, "leaf_class": 0,
            "leaf_score": 0, "_left": left, "_right": right,
            "left_child": 0, "right_child": 0, "threshold": int(thr)}


def _flatten_hand_tree(root):
    flat = []

    def visit(node):
        idx = len(flat)
        if int(node.get("is_leaf", 0)):
            flat.append(_leaf(node["leaf_class"], node["leaf_score"]))
        else:
            flat.append(_internal(node["feature_id"],
                                  node["threshold"], None, None))
            li = visit(node["_left"])
            ri = visit(node["_right"])
            flat[idx]["left_child"] = int(li)
            flat[idx]["right_child"] = int(ri)
        return idx

    visit(root)
    return flat


def _hand_trees():
    tier1 = _flatten_hand_tree(_internal(
        1, 300, _leaf(0, 0),
        _internal(7, 60000, _leaf(2, 0),
                  _internal(13, 10, _leaf(1, 0), _leaf(2, 0)))))
    e0 = _flatten_hand_tree(_internal(
        1, 500, _leaf(0, -80),
        _internal(0, 20000, _leaf(1, 80), _leaf(0, -20))))
    e1 = _flatten_hand_tree(_internal(
        7, 50000,
        _internal(8, 1000, _leaf(0, -60), _leaf(1, 40)),
        _leaf(1, 90)))
    e2_bidir = _flatten_hand_tree(_internal(
        15, 5, _leaf(0, -70),
        _internal(16, 100000, _leaf(1, 60), _leaf(0, 10))))
    e2_unidir = _flatten_hand_tree(_internal(
        12, 30000, _leaf(0, -70),
        _internal(13, 10, _leaf(1, 75), _leaf(0, -30))))
    return tier1, {0: e0, 1: e1, 2: e2_bidir}, {0: e0, 1: e1, 2: e2_unidir}


def _used_internal_features(nodes):
    return sorted({int(nd["feature_id"]) for nd in nodes
                   if not int(nd.get("is_leaf", 0))})


def _write_tier1_csv(path, nodes):
    rows = []
    for i, nd in enumerate(nodes):
        if int(nd["is_leaf"]):
            rows.append([i, 0, 1, int(nd["leaf_class"]), 0, 0, 0])
        else:
            rows.append([i, int(nd["feature_id"]), 0, 0,
                         int(nd["left_child"]), int(nd["right_child"]),
                         int(nd["threshold"])])
    return _write_csv(path, TIER1_HEADER, rows)


def _write_tier2_csv(path, by_expert):
    rows = []
    for e in range(3):
        for i, nd in enumerate(by_expert[e]):
            if int(nd["is_leaf"]):
                rows.append([e, i, 0, 1, int(nd["leaf_class"]),
                             int(nd["leaf_score"]), 0, 0, 0])
            else:
                rows.append([e, i, int(nd["feature_id"]), 0, 0, 0,
                             int(nd["left_child"]),
                             int(nd["right_child"]),
                             int(nd["threshold"])])
    return _write_csv(path, TIER2_HEADER, rows)


def _consensus_parity_unit(c_bin):
    tier1_nodes, bidir_trees, unidir_trees = _hand_trees()
    views_ok = bool(
        set(_used_internal_features(bidir_trees[0])).issubset(set(ot.VIEW0_PAYLOAD))
        and set(_used_internal_features(bidir_trees[1])).issubset(set(ot.VIEW1_TEMPORAL))
        and set(_used_internal_features(bidir_trees[2])).issubset(set(ot.VIEW2_BIDIR))
        and set(_used_internal_features(unidir_trees[2])).issubset(set(ot.VIEW2_UNIDIR)))
    n_vec = 1000
    threshold = 10
    rng = np.random.default_rng(SEED_CONSENSUS)
    X = _random_vectors(n_vec, SEED_CONSENSUS)
    expert_ids = rng.integers(0, 3, size=n_vec)
    flow_rows = [[int(v) for v in row] + [int(e)]
                 for row, e in zip(X, expert_ids)]

    configs = [
        {"name": "og_bidir_30_10", "trees": bidir_trees,
         "sw": 30, "ow": 10,
         "flags": ["--sticky-weight", "30", "--other-weight", "10",
                   "--tier2-threshold", str(threshold)]},
        {"name": "og_unidir_30_10", "trees": unidir_trees,
         "sw": 30, "ow": 10,
         "flags": ["--sticky-weight", "30", "--other-weight", "10",
                   "--tier2-threshold", str(threshold)]},
        {"name": "nomtd_10_10", "trees": bidir_trees,
         "sw": 10, "ow": 10,
         "flags": ["--sticky-weight", "10", "--other-weight", "10",
                   "--tier2-threshold", str(threshold)]},
    ]
    result = {"binary": str(c_bin), "vectors_per_config": int(n_vec),
              "tier2_threshold": int(threshold),
              "views_ok": bool(views_ok),
              "tier1_used_features": _used_internal_features(tier1_nodes),
              "expert_used_features_bidir": {
                  str(e): _used_internal_features(bidir_trees[e])
                  for e in range(3)},
              "expert_used_features_unidir_e2":
                  _used_internal_features(unidir_trees[2]),
              "configs": []}
    if not Path(c_bin).is_file():
        result["pass"] = False
        result["error"] = _missing_binary_error(c_bin)
        return result

    total_mismatches = 0
    all_ok = bool(views_ok)
    with tempfile.TemporaryDirectory(prefix="og_phase7c_consensus_") as tmp:
        workdir = Path(tmp)
        tier1_csv = _write_tier1_csv(workdir / "tier1.csv", tier1_nodes)
        for cfg in configs:
            tag = cfg["name"]
            tier2_csv = _write_tier2_csv(
                workdir / ("tier2_%s.csv" % tag), cfg["trees"])
            flows_csv = _write_csv(workdir / ("flows_%s.csv" % tag),
                                   FEATURES18 + ["expert_id"], flow_rows)
            out_csv = workdir / ("out_%s.csv" % tag)
            proc = _run_binary(Path(c_bin),
                               [str(tier1_csv), str(tier2_csv),
                                str(flows_csv), str(out_csv)]
                               + cfg["flags"])
            c_rows = []
            if proc.returncode == 0 and out_csv.is_file():
                with open(out_csv, newline="", encoding="utf-8") as fh:
                    for row in csv.DictReader(fh):
                        c_rows.append((int(row["tier1_class"]),
                                       int(row["tier2_class"]),
                                       int(row["weighted_score"]),
                                       int(row["disagreement_flag"])))
            mismatches = 0
            first = None
            compared = 0
            if proc.returncode != 0 or len(c_rows) != n_vec:
                mismatches = max(1, abs(len(c_rows) - n_vec))
                first = {"rc": int(proc.returncode),
                         "c_rows": int(len(c_rows)),
                         "expected_rows": int(n_vec)}
            else:
                for idx in range(n_vec):
                    row = X[idx]
                    exp_id = int(expert_ids[idx])
                    exp_t1 = int(ot.eval_tier1_nodes(tier1_nodes, row))
                    soft = ot.eval_tier2_all(cfg["trees"], row, exp_id,
                                             int(cfg["sw"]), int(cfg["ow"]),
                                             int(threshold))
                    exp = (exp_t1, int(soft["is_attack"]),
                           int(soft["norm_score"]),
                           int(soft["disagreement_flag"]))
                    compared += 1
                    if c_rows[idx] != exp:
                        mismatches += 1
                        if first is None:
                            first = {"index": int(idx),
                                     "expert_id": exp_id,
                                     "expected": list(exp),
                                     "got": list(c_rows[idx])}
            cfg_ok = bool(proc.returncode == 0 and mismatches == 0
                          and compared == n_vec and len(c_rows) == n_vec)
            all_ok = bool(all_ok and cfg_ok)
            total_mismatches += int(mismatches)
            result["configs"].append({
                "name": tag, "sticky_weight": int(cfg["sw"]),
                "other_weight": int(cfg["ow"]),
                "flags": [str(f) for f in cfg["flags"]],
                "rc": int(proc.returncode), "compared": int(compared),
                "mismatches": int(mismatches), "first_mismatch": first,
                "stderr_tail": (proc.stderr or "")[-2000:],
                "pass": cfg_ok})
    result["total_compared"] = int(n_vec * len(configs))
    result["total_mismatches"] = int(total_mismatches)
    result["pass"] = bool(all_ok and total_mismatches == 0)
    return result


# --------------------------------------------------- single-tree parity

def _run_c_tree_eval(c_bin, workdir, tag, model_csv, flows_csv):
    out_csv = Path(workdir) / ("c_tree_eval_out_%s.csv" % tag)
    proc = _run_binary(Path(c_bin),
                       [str(model_csv), str(flows_csv), str(out_csv)])
    preds = []
    if proc.returncode == 0 and out_csv.is_file():
        with open(out_csv, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                preds.append(int(row["pred_class"]))
    return proc, preds


def _v2_mode_probe(c_bin, workdir):
    model_csv = _write_csv(
        Path(workdir) / "probe_model.csv", TIER1_HEADER,
        [[0, 17, 0, 0, 1, 2, 5000],
         [1, 0, 1, 0, 0, 0, 0],
         [2, 0, 1, 1, 0, 0, 0]])
    rows = []
    expected = []
    for asym, want in [(5000, 0), (5001, 1), (0, 0), (10000, 1)]:
        r = [0] * 18
        r[17] = int(asym)
        rows.append(r)
        expected.append(int(want))
    flows_csv = _write_csv(Path(workdir) / "probe_flows18.csv",
                           FEATURES18, rows)
    if not Path(c_bin).is_file():
        return {"pass": False, "error": _missing_binary_error(c_bin),
                "expected": expected}
    proc, preds = _run_c_tree_eval(c_bin, workdir, "probe",
                                   model_csv, flows_csv)
    ok = bool(proc.returncode == 0 and preds == expected)
    info = {"rc": int(proc.returncode), "expected": expected,
            "got": preds, "pass": ok,
            "stderr_tail": (proc.stderr or "")[-2000:]}
    if not ok:
        info["mode_error"] = (
            "c_tree_eval binary at %s does not provide the additive "
            "18-feature v2 mode (flows header win_bytes/feature_id "
            "17 probe rejected); primary must rebuild "
            "data_plane/c_tree_eval from the updated source first"
            % c_bin)
    return info


def _make_single_tree_data(seed):
    """Subtype-structured synthetic data (seeded ranges per subtype).

    Benign: B1 large-packet/short (x150), B2 large-packet/long
    slow benign (x150). Attacks: A1 small/long (x150), A2
    adjacent small/short (x150), A3 large/long (x100, benign-like
    ewma_pkt_len but attack-like srv/asym ranges). No single
    allowed feature separates every subtype, so the learned
    depth-8 trees are multi-level; the CostAware tree must use
    v2-only features (>11) to separate B2 from A3.
    """
    rng = np.random.default_rng(int(seed))
    blocks = []

    def _subtype(count, ewma_lo, ewma_hi, dur_lo, dur_hi, asym_lo,
                 asym_hi, srvb_lo, srvb_hi, srvp, label):
        n = int(count)
        ewma = rng.integers(ewma_lo, ewma_hi + 1, size=n)
        pkts = np.full(n, 10, dtype=np.int64)
        X = np.zeros((n, 18), dtype=np.int64)
        X[:, 0] = ewma * pkts
        X[:, 1] = ewma
        X[:, 2] = np.maximum(40, ewma - 20)
        X[:, 3] = ewma + 20
        X[:, 4] = 40
        X[:, 5] = 0
        X[:, 6] = pkts
        X[:, 7] = rng.integers(dur_lo, dur_hi + 1, size=n)
        X[:, 8] = 500
        X[:, 9] = 400
        X[:, 10] = 600
        X[:, 11] = 200
        X[:, 12] = 20000
        X[:, 13] = 2
        X[:, 14] = 8
        X[:, 15] = int(srvp)
        X[:, 16] = rng.integers(srvb_lo, srvb_hi + 1, size=n)
        X[:, 17] = rng.integers(asym_lo, asym_hi + 1, size=n)
        blocks.append((X, np.full(n, int(label), dtype=np.int64)))

    _subtype(150, 750, 850, 4000, 6000, 100, 200, 14000, 16000, 10, 0)
    _subtype(150, 750, 850, 90000, 110000, 100, 200, 14000, 16000, 10, 0)
    _subtype(150, 30, 50, 90000, 110000, 8000, 10000, 1000, 3000, 2, 1)
    _subtype(150, 170, 190, 4000, 6000, 8000, 10000, 1000, 3000, 2, 1)
    _subtype(100, 750, 850, 90000, 110000, 8000, 10000, 1000, 3000, 2, 1)
    X = np.vstack([b[0] for b in blocks]).astype(np.int64)
    y = np.concatenate([b[1] for b in blocks]).astype(np.int64)
    idx = rng.permutation(len(y))
    return X[idx], y[idx]

def _legacy_smoke(c_bin, workdir):
    model_csv = _write_csv(
        Path(workdir) / "legacy_model.csv", TIER1_HEADER,
        [[0, 0, 0, 0, 1, 2, 10],
         [1, 0, 1, 0, 0, 0, 0],
         [2, 1, 0, 0, 3, 4, 100],
         [3, 0, 1, 1, 0, 0, 0],
         [4, 0, 1, 0, 0, 0, 0]])
    rows = []
    for pkt_count, byte_count in [(10, 0), (11, 100), (11, 101)]:
        r = [0] * 12
        r[0] = int(pkt_count)
        r[1] = int(byte_count)
        rows.append(r)
    expected = [0, 1, 0]
    flows_csv = _write_csv(Path(workdir) / "legacy_flows12.csv",
                           FEATURES12, rows)
    proc, preds = _run_c_tree_eval(c_bin, workdir, "legacy",
                                   model_csv, flows_csv)
    ok = bool(proc.returncode == 0 and preds == expected)
    return {"rc": int(proc.returncode), "expected": expected,
            "got": preds, "pass": ok,
            "stderr_tail": (proc.stderr or "")[-2000:]}


def _single_tree_parity_unit(c_bin):
    result = {"binary": str(c_bin), "vectors_per_config": 1000}
    if not Path(c_bin).is_file():
        result["pass"] = False
        result["error"] = _missing_binary_error(c_bin)
        return result
    Xv = _random_vectors(1000, SEED_SINGLE_VECTORS)
    flow_rows = [[int(v) for v in row] for row in Xv]
    X, y = _make_single_tree_data(8001)
    X_pert = ot.perturbed_attack_copies(X[y == 1])
    X_adv = np.vstack([X, X_pert]).astype(np.int64)
    y_adv = np.concatenate([y, np.ones(len(X_pert), dtype=np.int64)])
    specs = [
        {"name": "vanilla_18mode", "X": X, "y": y,
         "allowed": list(range(12)), "robust": False, "lam": 0.0},
        {"name": "advtrain_18mode", "X": X_adv, "y": y_adv,
         "allowed": list(range(12)), "robust": False, "lam": 0.0},
        {"name": "costaware_static_18mode", "X": X, "y": y,
         "allowed": list(range(18)), "robust": True, "lam": 1.5},
    ]
    with tempfile.TemporaryDirectory(prefix="og_phase7c_single_") as tmp:
        workdir = Path(tmp)
        probe = _v2_mode_probe(c_bin, workdir)
        legacy = _legacy_smoke(c_bin, workdir)
        flows_csv = _write_csv(workdir / "flows18_single.csv",
                               FEATURES18, flow_rows)
        cases = []
        all_ok = bool(probe.get("pass") and legacy.get("pass"))
        for spec in specs:
            tree = ot.train_single_tree(
                spec["X"], spec["y"],
                allowed_features=spec["allowed"],
                max_depth_edges=8, lam=float(spec["lam"]),
                robust=bool(spec["robust"]))
            node_count = int(len(tree.nodes_))
            used = _used_internal_features(tree.nodes_)
            model_csv = workdir / ("model_%s.csv" % spec["name"])
            ot.export_single_tree_csv(tree, str(model_csv))
            proc, preds = _run_c_tree_eval(c_bin, workdir, spec["name"],
                                           model_csv, flows_csv)
            mismatches = 0
            compared = 0
            first = None
            if proc.returncode != 0 or len(preds) != len(flow_rows):
                mismatches = max(1, abs(len(preds) - len(flow_rows)))
                first = {"rc": int(proc.returncode),
                         "c_rows": int(len(preds)),
                         "expected_rows": int(len(flow_rows))}
            else:
                for idx, row in enumerate(Xv):
                    want = int(ot.predict_single_tree(tree, row))
                    compared += 1
                    if preds[idx] != want:
                        mismatches += 1
                        if first is None:
                            first = {"index": int(idx),
                                     "expected": want,
                                     "got": int(preds[idx])}
            case_ok = bool(proc.returncode == 0 and mismatches == 0
                           and compared == len(flow_rows)
                           and node_count <= 512)
            if spec["name"] == "costaware_static_18mode":
                # Proof the 18-feature mode is actually exercised:
                # the CostAware tree must split on a v2-only id.
                case_ok = bool(case_ok and any(f > 11 for f in used))
            all_ok = bool(all_ok and case_ok)
            entry = {"name": spec["name"],
                     "allowed_features": [int(v) for v in spec["allowed"]],
                     "robust": bool(spec["robust"]),
                     "lam": float(spec["lam"]),
                     "train_rows": int(len(spec["y"])),
                     "node_count": node_count,
                     "depth_edges": int(getattr(tree, "depth_edges_", 0)),
                     "used_internal_features": used,
                     "uses_feature_gt11": bool(any(f > 11 for f in used)),
                     "rc": int(proc.returncode),
                     "compared": int(compared),
                     "mismatches": int(mismatches),
                     "first_mismatch": first,
                     "stderr_tail": (proc.stderr or "")[-2000:],
                     "pass": case_ok}
            if proc.returncode != 0:
                entry["mode_error"] = (
                    "c_tree_eval rejected the v2-header flows file "
                    "(rc=%d); this is the expected failure of a "
                    "legacy-only binary -- primary must rebuild "
                    "data_plane/c_tree_eval with the additive "
                    "18-feature mode" % int(proc.returncode))
            cases.append(entry)
        result["v2_mode_probe"] = probe
        result["legacy_smoke"] = legacy
        result["cases"] = cases
        result["total_compared"] = int(
            sum(c["compared"] for c in cases))
        result["total_mismatches"] = int(
            sum(c["mismatches"] for c in cases))
        result["pass"] = bool(all_ok)
    return result


# ------------------------------------------------------------------ main

def run_unit(c_og_eval=None, c_tree_eval=None):
    unit = {}

    def _try(key, fn):
        try:
            unit[key] = fn()
        except Exception as exc:  # fail loudly, never as a pass
            unit[key] = {"pass": False,
                         "error": "%s: %s" % (type(exc).__name__, exc)}

    _try("gini_fuzz", _gini_fuzz_unit)
    _try("feature_disjointness", _feature_disjointness_unit)
    _try("tier1_robust_demotion", _tier1_robust_demotion_unit)
    _try("consensus_parity", lambda: _consensus_parity_unit(c_og_eval))
    _try("single_tree_parity", lambda: _single_tree_parity_unit(c_tree_eval))
    keys = ["gini_fuzz", "feature_disjointness",
            "tier1_robust_demotion", "consensus_parity",
            "single_tree_parity"]
    unit["pass"] = bool(all(bool(unit[k].get("pass")) for k in keys))
    return unit


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phase 7C trainer tests (gini fuzz, disjointness, "
                    "tier1 robust demotion, consensus parity, "
                    "single-tree parity)")
    parser.add_argument("--mode", choices=["unit"], default="unit")
    parser.add_argument("--c-og-eval", default=None,
                        help="path to c_og_eval (default: "
                             "data_plane/c_og_eval derived from repo root)")
    parser.add_argument("--c-tree-eval", default=None,
                        help="path to c_tree_eval (default: "
                             "data_plane/c_tree_eval derived from repo root)")
    args = parser.parse_args(argv)
    c_og_eval = _resolve_binary("c_og_eval", args.c_og_eval)
    c_tree_eval = _resolve_binary("c_tree_eval", args.c_tree_eval)
    out = {"unit": run_unit(c_og_eval, c_tree_eval)}
    print(json.dumps(out, sort_keys=True), flush=True)
    return 0 if out["unit"]["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())