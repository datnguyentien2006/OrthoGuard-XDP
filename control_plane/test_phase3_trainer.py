#!/usr/bin/env python3
"""Phase 3 trainer unit tests + Python-vs-C parity gate.

Unit mode (default): synthetic deterministic constructions.
Parity mode: compare Python mirrors against c_og_eval (OrthoGuard
bidir/unidir trained models) and c_tree_eval (Vanilla/AdvTrain) on
held-out live captured flows.
"""

import argparse
import csv
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import baselines  # noqa: E402
import ortho_trainer as ot  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def _unit_cost_preference():
    # 200 benign / 200 attack. mean_pkt_len (idx2, cost0.30) and
    # asym_ratio_x100 (idx17, cost0.95) both perfectly separate with
    # equal clean gain 0.5; all other features constant.
    n = 200
    X = np.zeros((2 * n, 18), dtype=np.int64)
    y = np.array([0] * n + [1] * n, dtype=np.int64)
    X[:n, 2] = 100
    X[n:, 2] = 300
    X[:n, 17] = 10000
    X[n:, 17] = 20000
    tree_cost = ot.CostAwareRobustTree(max_depth_edges=3, lam=1.5)
    tree_cost.fit(X, y)
    tree_flat = ot.CostAwareRobustTree(max_depth_edges=3, lam=0.0)
    tree_flat.fit(X, y)
    root_cost = int(tree_cost.nodes_[0]["feature_id"])
    root_flat = int(tree_flat.nodes_[0]["feature_id"])
    return {"root_feature_cost_weighted": root_cost,
            "root_feature_flat": root_flat,
            "pass": bool(root_cost == 17 and root_flat == 2)}


def _unit_asymmetric_margin():
    # Single varying feature: min_pkt_len (idx3, eps_up=300, eps_down=0).
    # Benign@1000 x100; attacks @900 x30 (near), @100 x30 (far), @2000 x40.
    # Clean best split tau=900 (gain 0.214); robust best tau=1000
    # (gain 0.125) because at tau=900 the 30 band attacks within
    # (900-300, 900] are pessimistically moved right, collapsing the
    # robust gain at 900 to 0. Hand-computed in the Phase 3 design notes.
    X = np.zeros((200, 18), dtype=np.int64)
    y = np.array([0] * 100 + [1] * 100, dtype=np.int64)
    X[0:100, 3] = 1000
    X[100:130, 3] = 900
    X[130:160, 3] = 100
    X[160:200, 3] = 2000
    clean = ot.CostAwareRobustTree(max_depth_edges=3, robust=False)
    clean.fit(X, y)
    robust = ot.CostAwareRobustTree(max_depth_edges=3, robust=True)
    robust.fit(X, y)
    ct = int(clean.nodes_[0]["threshold"])
    rt = int(robust.nodes_[0]["threshold"])
    cf = int(clean.nodes_[0]["feature_id"])
    rf = int(robust.nodes_[0]["feature_id"])
    return {"clean_root": [cf, ct], "robust_root": [rf, rt],
            "pass": bool(cf == 3 and ct == 900 and rf == 3 and rt == 1000)}


def _unit_node_budget():
    # Hard-cap regression: deep separable data with tiny max_nodes.
    n = 100
    X = np.zeros((2 * n, 18), dtype=np.int64)
    y = np.array([0] * n + [1] * n, dtype=np.int64)
    X[:n, 2] = 100
    X[n:, 2] = 300
    X[:n, 17] = 10000
    X[n:, 17] = 20000
    X[:, 0] = np.arange(2 * n) % 7
    tree = ot.CostAwareRobustTree(max_depth_edges=10, max_nodes=5)
    tree.fit(X, y)
    return {"node_count": int(len(tree.nodes_)),
            "pass": bool(len(tree.nodes_) <= 5)}


def _unit_family_weights():
    # (a) benign_normal x600, benign_3g x400, slowloris x9000,
    # http_flood x100, tls_c2 x100 (10200 rows; y=0 for benign rows).
    families = (["benign_normal"] * 600 + ["benign_3g"] * 400
                + ["slowloris"] * 9000 + ["http_flood"] * 100
                + ["tls_c2"] * 100)
    y = np.array([0] * 1000 + [1] * 9200, dtype=np.int64)
    w = ot.family_sample_weights(families, y)
    segments = {
        "benign_normal": w[0:600],
        "benign_3g": w[600:1000],
        "slowloris": w[1000:10000],
        "http_flood": w[10000:10100],
        "tls_c2": w[10100:10200],
    }
    benign_sum = float(w[y == 0].sum())
    attack_sum = float(w[y == 1].sum())
    benign_3g_share = (float(segments["benign_3g"].sum()) / benign_sum
                       if benign_sum > 0 else 0.0)
    attack_shares = {}
    for fam in ("slowloris", "http_flood", "tls_c2"):
        attack_shares[fam] = (float(segments[fam].sum()) / attack_sum
                              if attack_sum > 0 else 0.0)
    constant_within_family = bool(all(
        float(seg.max()) - float(seg.min()) <= 1e-12
        for seg in segments.values()))
    ok = (abs(benign_sum - attack_sum) <= 1e-9
          and abs(benign_3g_share - 0.375) <= 1e-9
          and all(abs(v - (1.0 / 3.0)) <= 1e-9
                  for v in attack_shares.values())
          and constant_within_family)
    return {"benign_weight_sum": benign_sum,
            "attack_weight_sum": attack_sum,
            "benign_3g_share_of_benign": benign_3g_share,
            "attack_family_shares": attack_shares,
            "constant_within_family": constant_within_family,
            "pass": bool(ok)}


def _unit_calibration_subthreshold():
    # (b) Synthetic separable-by-tier2-score construction.
    # Only pkt_count (idx0) varies; every other feature is 0.
    # Train levels (pkt_count: benign / attack, families split):
    #   100: 100 benign / 0 attack   -> tier1 fastpass, tier2 score -100
    #   200:  40 benign / 60 attack  -> tier1 escalate, tier2 score +26
    #   300:  20 benign / 80 attack  -> tier1 escalate, tier2 score +64
    # Family-weighted attack purities at 200/300 are ~0.63/~0.82, so
    # both leaves escalate at every Phase-4B tier1 sweep point,
    # while pkt100 fast-passes (offload > 0, fastdrop clean = 0).
    # With expert_id=0 (sticky weight 20; other experts 10/10, and
    # expert2 has no pkt_count split with overall score 0) the
    # weighted tier2 scores are +78 at pkt200 and +192 at pkt300.
    # Validation clean rows sit at pkt100/200, so the default
    # threshold 0 false-positives about half of each clean family,
    # while Phase-4B tier2 thresholds (10..300 step 5) >= 80 keep
    # clean FPR at 0 and pkt300 attacks (score +192) stay positive;
    # tie-break (max recall, then lowest threshold) chooses 80.
    # Phase-4B tier1 sweep labels are unchanged here: the pkt200
    # leaf (~0.63 attack) and pkt300 leaf (~0.82 attack) escalate
    # at every p_ben in {0.85..0.97} x p_atk in {0.95,0.97,0.99},
    # while the pkt100 leaf (p_ben=1.0, n=100) fast-passes, so
    # fastdrop FPR = 0 and attack escape = 0 at every sweep point.
    # Flow grouping (Phase 4B): every original validation row is a
    # distinct flow. Two extra duplicated-key flows are appended
    # below: (i) benign_normal snapshots at pkt3+pkt200 under one
    # key -- only the pkt200 snapshot is >= min_pkts (5/6), so the
    # flow is counted once, as a pkt200 evaluated row; and
    # (ii) benign_3g snapshots at pkt100+pkt200 under one key --
    # counted once, at its first evaluated snapshot (pkt100,
    # fastpass). Grouped evaluated counts are therefore
    # benign_normal 101 (50@100 + 50@200 + special pkt200),
    # benign_3g 101 (50@100 + 50@200 + duplicate-flow pkt100),
    # attacks 99; total rows 303, flow groups 301. At threshold 0
    # grouped FPRs are 51/101 (normal) and 50/101 (3g); at the
    # chosen threshold 80 both are 0. Clean offload is
    # 101 fastpass / 202 evaluated = 0.5.
    def _build(specs):
        rows = []
        ys = []
        fams = []
        for pkt, fam, label, count in specs:
            for _ in range(count):
                row = np.zeros((18,), dtype=np.int64)
                row[0] = int(pkt)
                rows.append(row)
                ys.append(int(label))
                fams.append(fam)
        X = (np.vstack(rows) if rows
             else np.zeros((0, 18), dtype=np.int64))
        return (X.astype(np.int64, copy=False),
                np.array(ys, dtype=np.int64), fams)

    train_specs = [
        (100, "benign_normal", 0, 60), (100, "benign_3g", 0, 40),
        (200, "benign_normal", 0, 25), (200, "benign_3g", 0, 15),
        (200, "slowloris", 1, 20), (200, "http_flood", 1, 20),
        (200, "tls_c2", 1, 20),
        (300, "benign_normal", 0, 10), (300, "benign_3g", 0, 10),
        (300, "slowloris", 1, 30), (300, "http_flood", 1, 25),
        (300, "tls_c2", 1, 25),
    ]
    val_specs = [
        (100, "benign_normal", 0, 50), (200, "benign_normal", 0, 50),
        (100, "benign_3g", 0, 50), (200, "benign_3g", 0, 50),
        (300, "slowloris", 1, 33), (300, "http_flood", 1, 33),
        (300, "tls_c2", 1, 33),
    ]
    X_train, y_train, train_families = _build(train_specs)
    X_val, y_val, val_families = _build(val_specs)
    # Phase-4B flow-grouped calibration: a unique key per original
    # row (row-as-flow), plus the two duplicated-key flows whose
    # grouped arithmetic is documented above.
    val_flow_keys = ["val-%04d" % i for i in range(len(y_val))]
    _extra_rows = []
    _extra_y = []
    _extra_fams = []
    _extra_keys = []
    for _pkt, _fam, _key in (
            (3, "benign_normal", "val-special-subthreshold-flow"),
            (200, "benign_normal", "val-special-subthreshold-flow"),
            (100, "benign_3g", "val-special-duplicate-flow"),
            (200, "benign_3g", "val-special-duplicate-flow")):
        _row = np.zeros((18,), dtype=np.int64)
        _row[0] = int(_pkt)
        _extra_rows.append(_row)
        _extra_y.append(0)
        _extra_fams.append(_fam)
        _extra_keys.append(_key)
    X_val = np.vstack([X_val, np.vstack(_extra_rows)])
    y_val = np.concatenate(
        [y_val, np.array(_extra_y, dtype=np.int64)])
    val_families = list(val_families) + _extra_fams
    val_flow_keys = val_flow_keys + _extra_keys
    val_experts = np.zeros((len(y_val),), dtype=np.int64)
    trainer = ot.OrthoGuardTrainer(bidir=True)
    trainer.fit(X_train, y_train, families=train_families)

    def _rates(min_pkts, threshold):
        # Per-clean-family grouped FPR via the trainer's own
        # calibrated path, mirroring calibrate(): rows sharing a
        # flow key count once, at their first evaluated snapshot
        # (smallest pkt_count >= min_pkts; ties -> earliest row).
        groups = {}
        for i, key in enumerate(val_flow_keys):
            groups.setdefault(key, []).append(i)
        first_eval = []
        for idxs in groups.values():
            best = None
            for i in idxs:
                if int(X_val[i, 0]) >= int(min_pkts) and (
                        best is None
                        or int(X_val[i, 0]) < int(X_val[best, 0])):
                    best = i
            if best is not None:
                first_eval.append(int(best))
        out = {}
        for fam in ("benign_normal", "benign_3g"):
            ev = 0
            fp = 0
            for i in first_eval:
                if int(y_val[i]) != 0 or val_families[i] != fam:
                    continue
                ev += 1
                pred = trainer._cascade_predict_calibrated(
                    X_val[i], int(val_experts[i]), int(min_pkts),
                    int(threshold))
                if int(pred) == 1:
                    fp += 1
            out[fam] = (fp / float(ev)) if ev else 0.0
        return out

    default_rates = _rates(int(trainer.min_pkts_to_eval_), 0)
    # Explicit alpha_fpr=0.03 preserves the original tolerance;
    # the chosen grouped FPR is 0, so it also meets the new
    # default alpha_fpr=0.025.
    cal = trainer.calibrate(X_val, y_val, val_families, val_experts,
                            flow_keys=val_flow_keys, alpha_fpr=0.03)
    chosen_threshold = int(cal["tier2_vote_threshold"])
    chosen_min_pkts = int(cal["min_pkts_to_eval"])
    chosen_t1 = [c for c in trainer.calibration_["tier1_candidates"]
                 if float(c["p_ben"]) == float(cal["tier1_p_ben"])
                 and float(c["p_atk"]) == float(cal["tier1_p_atk"])
                 and int(c["min_pkts"]) == chosen_min_pkts][0]
    chosen_t2 = [c for c in trainer.calibration_["tier2_candidates"]
                 if int(c["threshold"]) == chosen_threshold][0]
    recomputed_rates = _rates(chosen_min_pkts, chosen_threshold)
    # Every evaluated validation row is the sample here:
    # predict_cascade (stored defaults) must agree with
    # _cascade_predict_calibrated at the chosen (min_pkts, thr).
    sample_matches = bool(all(
        int(trainer.predict_cascade(X_val[i], int(val_experts[i]))[1])
        == int(trainer._cascade_predict_calibrated(
            X_val[i], int(val_experts[i]), chosen_min_pkts,
            chosen_threshold))
        for i in range(len(y_val))
        if int(X_val[i, 0]) >= chosen_min_pkts))
    recomputed_matches = bool(
        abs(recomputed_rates["benign_normal"]
            - float(chosen_t2["fpr_normal"])) <= 1e-12
        and abs(recomputed_rates["benign_3g"]
                - float(chosen_t2["fpr_3g"])) <= 1e-12)
    grouped_counts_once = bool(
        int(chosen_t2["evaluated_normal"]) == 101
        and int(chosen_t2["evaluated_3g"]) == 101
        and int(chosen_t2["evaluated_attack"]) == 99
        and int(cal["val"]["evaluated_flows"]) == 301
        and int(len(val_flow_keys)) == 303
        and int(len(set(val_flow_keys))) == 301)
    calibration = {
        "default_threshold_fpr_normal": float(
            default_rates["benign_normal"]),
        "default_threshold_fpr_3g": float(default_rates["benign_3g"]),
        "feasible_tier1": bool(cal["feasible_tier1"]),
        "feasible_tier2": bool(cal["feasible_tier2"]),
        "chosen_threshold": chosen_threshold,
        "chosen_min_pkts": chosen_min_pkts,
        "chosen_tier1_p_ben": float(cal["tier1_p_ben"]),
        "chosen_tier1_p_atk": float(cal["tier1_p_atk"]),
        "tier2_fpr_normal": float(chosen_t2["fpr_normal"]),
        "tier2_fpr_3g": float(chosen_t2["fpr_3g"]),
        "tier1_fastdrop_fpr_normal": float(
            cal["val"]["clean_normal"]["fpr_fastdrop"]),
        "tier1_fastdrop_fpr_3g": float(
            cal["val"]["clean_3g"]["fpr_fastdrop"]),
        "tier1_fastdrop_fpr_chosen": float(max(
            float(chosen_t1["fastdrop_fpr_normal"]),
            float(chosen_t1["fastdrop_fpr_3g"]))),
        "tier1_fastdrop_fpr_normal_chosen": float(
            chosen_t1["fastdrop_fpr_normal"]),
        "tier1_fastdrop_fpr_3g_chosen": float(
            chosen_t1["fastdrop_fpr_3g"]),
        "offload_eval": float(chosen_t1["offload_eval"]),
        "recomputed_fpr_normal": float(recomputed_rates["benign_normal"]),
        "recomputed_fpr_3g": float(recomputed_rates["benign_3g"]),
        "recomputed_matches_calibration": recomputed_matches,
        "sample_verdicts_match_predict_cascade": sample_matches,
        "val_rows": int(len(y_val)),
        "val_flow_groups": int(len(set(val_flow_keys))),
        "grouped_evaluated_normal": int(
            chosen_t2["evaluated_normal"]),
        "grouped_evaluated_3g": int(chosen_t2["evaluated_3g"]),
        "grouped_evaluated_attack": int(
            chosen_t2["evaluated_attack"]),
        "grouped_counts_once": grouped_counts_once,
    }
    calibration_pass = bool(
        default_rates["benign_normal"] > 0.03
        and default_rates["benign_3g"] > 0.03
        and bool(cal["feasible_tier1"])
        and bool(cal["feasible_tier2"])
        and 10 <= chosen_threshold <= 300
        and float(chosen_t2["fpr_normal"]) <= 0.03 + 1e-12
        and float(chosen_t2["fpr_3g"]) <= 0.03 + 1e-12
        and float(cal["val"]["clean_normal"]["fpr_fastdrop"]) <= 0.01 + 1e-12
        and float(cal["val"]["clean_3g"]["fpr_fastdrop"]) <= 0.01 + 1e-12
        and float(chosen_t1["fastdrop_fpr_normal"]) <= 0.01 + 1e-12
        and float(chosen_t1["fastdrop_fpr_3g"]) <= 0.01 + 1e-12
        and float(chosen_t1["offload_eval"]) > 0.0
        and recomputed_matches
        and sample_matches
        and grouped_counts_once)

    # (c) Sub-threshold accounting semantics (Python mirror only).
    # Live mapping: the BPF data plane increments sub_threshold_pass
    # for exactly these packets (pkt_count < min_pkts_to_eval); they
    # are never evaluated and pass through as benign (final label
    # 0). This unit test covers only the Python mirror semantics.
    min_pkts = int(trainer.min_pkts_to_eval_)
    sub_row = np.zeros((18,), dtype=np.int64)
    sub_row[0] = min_pkts - 1
    sub_result = trainer.predict_cascade(sub_row, 0)
    esc_row = np.zeros((18,), dtype=np.int64)
    esc_row[0] = 200
    esc_result = trainer.predict_cascade(esc_row, 0)
    clear_row = np.zeros((18,), dtype=np.int64)
    clear_row[0] = 100
    clear_result = trainer.predict_cascade(clear_row, 0)
    subthreshold = {
        "min_pkts_to_eval": min_pkts,
        "subthreshold_pkt_count": int(min_pkts - 1),
        "subthreshold_result": [int(sub_result[0]), int(sub_result[1]),
                                sub_result[2], int(sub_result[3])],
        "subthreshold_final_verdict": int(sub_result[1]),
        "escalated_tier1": int(esc_result[0]),
        "escalated_weighted_score": (
            None if esc_result[2] is None else int(esc_result[2])),
        "clear_tier1": int(clear_result[0]),
        "clear_weighted_score": (
            None if clear_result[2] is None else int(clear_result[2])),
    }
    # Phase 5B Fix-1: min_pkts grid includes 4 and tier1 leaves are
    # labeled by first-eval validation purity, so the all-zero-feature
    # pkt200 row now legitimately CLEARs (tier1==0, score None) instead
    # of escalating (2, score) as under pooled training purity.
    subthreshold_pass = bool(
        min_pkts in (4, 5, 6)
        and int(sub_result[1]) == 0
        and sub_result[2] is None
        and int(esc_result[0]) != 1
        and (esc_result[2] is None if int(esc_result[0]) == 0
             else esc_result[2] is not None)
        and int(clear_result[0]) != 2
        and clear_result[2] is None)
    return {"calibration": calibration, "subthreshold": subthreshold,
            "pass": bool(calibration_pass and subthreshold_pass)}


def _unit_downsample_slowloris():
    # slowloris x9000 + http_flood x100 + tls_c2 x100 + benign
    # (benign_normal x60, benign_3g x40). Cap is
    # ceil(2.0 * max(100, 100)) = 200 slowloris rows; every other
    # family is untouched. Column 0 stores the original row index
    # so the kept slowloris rows are identifiable (original
    # slowloris indices are 100..9099 under this layout).
    families = (["benign_normal"] * 60 + ["benign_3g"] * 40
                + ["slowloris"] * 9000 + ["http_flood"] * 100
                + ["tls_c2"] * 100)
    y = np.array([0] * 100 + [1] * 9200, dtype=np.int64)
    X = np.zeros((len(y), 18), dtype=np.int64)
    X[:, 0] = np.arange(len(y))
    expert_ids = (np.arange(len(y)) % 3).astype(np.int64)
    (X2, y2, families2, experts2, stats) = ot.downsample_slowloris(
        X, y, families, expert_ids=expert_ids, seed=42, cap_ratio=2.0)
    (X2b, y2b, families2b, experts2b, _stats_b) = \
        ot.downsample_slowloris(
            X, y, families, expert_ids=expert_ids, seed=42,
            cap_ratio=2.0)

    def _counts(fams):
        out = {}
        for f in fams:
            out[f] = int(out.get(f, 0) + 1)
        return out

    counts_after = _counts(families2)
    kept_slow = [int(X2[i, 0]) for i, f in enumerate(families2)
                 if f == "slowloris"]
    deterministic = bool(
        np.array_equal(X2, X2b)
        and np.array_equal(y2, y2b)
        and list(families2) == list(families2b)
        and experts2 is not None and experts2b is not None
        and np.array_equal(experts2, experts2b))
    others_unchanged = bool(
        counts_after.get("http_flood") == 100
        and counts_after.get("tls_c2") == 100
        and counts_after.get("benign_normal") == 60
        and counts_after.get("benign_3g") == 40)
    ok = bool(
        counts_after.get("slowloris") == 200
        and int(stats["slowloris_before"]) == 9000
        and int(stats["cap"]) == 200
        and int(stats["slowloris_after"]) == 200
        and others_unchanged
        and deterministic
        and len(kept_slow) == 200
        and len(set(kept_slow)) == 200
        and kept_slow == sorted(kept_slow)
        and all(100 <= v < 9100 for v in kept_slow))
    return {"slowloris_before": int(stats["slowloris_before"]),
            "cap": int(stats["cap"]),
            "slowloris_after": int(stats["slowloris_after"]),
            "counts_after": counts_after,
            "deterministic_same_seed": deterministic,
            "kept_slowloris_unique": int(len(set(kept_slow))),
            "pass": bool(ok)}


def _unit_tier1_offload():
    # Perfectly separable by mean_pkt_len (idx2, cost 0.30):
    # benign @100 vs attack @300; pkt_count (idx0) = 10 constant,
    # so every validation row is evaluated at min_pkts 5 and 6.
    # Train benign leaf purity counts: 100 benign / 0 attack
    # (60 benign_normal + 40 benign_3g) -> p_ben = 1.0, n = 100
    # >= 20, so the leaf clears at every sweep p_ben <= 0.97.
    # Train attack leaf: 0 benign / 100 attack (40 slowloris +
    # 30 http_flood + 30 tls_c2) -> p_atk = 1.0, escape = 0.
    # Hence the Phase-4B tier1 sweep is feasible (fastdrop FPR 0
    # on both clean families, attack escape 0) with validation
    # offload 100/100 = 1.0: every benign row lands in the
    # clearing leaf.
    def _build(specs):
        rows = []
        ys = []
        fams = []
        for mean_len, fam, label, count in specs:
            for _ in range(count):
                row = np.zeros((18,), dtype=np.int64)
                row[0] = 10
                row[2] = int(mean_len)
                rows.append(row)
                ys.append(int(label))
                fams.append(fam)
        X = (np.vstack(rows) if rows
             else np.zeros((0, 18), dtype=np.int64))
        return (X.astype(np.int64, copy=False),
                np.array(ys, dtype=np.int64), fams)

    train_specs = [
        (100, "benign_normal", 0, 60), (100, "benign_3g", 0, 40),
        (300, "slowloris", 1, 40), (300, "http_flood", 1, 30),
        (300, "tls_c2", 1, 30),
    ]
    val_specs = [
        (100, "benign_normal", 0, 50), (100, "benign_3g", 0, 50),
        (300, "slowloris", 1, 20), (300, "http_flood", 1, 20),
        (300, "tls_c2", 1, 20),
    ]
    X_train, y_train, train_families = _build(train_specs)
    X_val, y_val, val_families = _build(val_specs)
    val_experts = np.zeros((len(y_val),), dtype=np.int64)
    val_flow_keys = ["t1off-%04d" % i for i in range(len(y_val))]
    trainer = ot.OrthoGuardTrainer(bidir=True)
    trainer.fit(X_train, y_train, families=train_families)
    benign_leaves = [nd for nd in trainer.tier1_nodes
                     if int(nd["is_leaf"]) and int(nd["n_attack"]) == 0]
    benign_leaf = (max(benign_leaves, key=lambda nd: int(nd["n"]))
                   if benign_leaves else None)
    benign_leaf_n = int(benign_leaf["n"]) if benign_leaf else 0
    benign_leaf_purity = (
        1.0 - float(benign_leaf["n_attack"]) / float(benign_leaf_n)
        if benign_leaf_n else 0.0)
    cal = trainer.calibrate(X_val, y_val, val_families, val_experts,
                            flow_keys=val_flow_keys)
    chosen_t1_list = [c for c in trainer.calibration_["tier1_candidates"]
                      if float(c["p_ben"]) == float(cal["tier1_p_ben"])
                      and float(c["p_atk"]) == float(cal["tier1_p_atk"])
                      and int(c["min_pkts"]) == int(
                          cal["min_pkts_to_eval"])]
    chosen_t1 = chosen_t1_list[0] if chosen_t1_list else {}
    offload = float(cal["val"]["tier1_offload_eval"])
    return {"feasible_tier1": bool(cal["feasible_tier1"]),
            "tier1_offload_eval": offload,
            "chosen_tier1_p_ben": float(cal["tier1_p_ben"]),
            "chosen_tier1_p_atk": float(cal["tier1_p_atk"]),
            "chosen_min_pkts": int(cal["min_pkts_to_eval"]),
            "benign_leaf_train_n": benign_leaf_n,
            "benign_leaf_train_n_attack": (
                int(benign_leaf["n_attack"]) if benign_leaf else 0),
            "benign_leaf_purity": float(benign_leaf_purity),
            "chosen_tier1_feasible": bool(
                chosen_t1.get("feasible", False)),
            "chosen_tier1_offload_eval": float(
                chosen_t1.get("offload_eval", 0.0)),
            "pass": bool(cal["feasible_tier1"] and offload > 0.0
                         and benign_leaf_n >= 20
                         and benign_leaf_purity >= 0.97)}


def run_unit():
    cost = _unit_cost_preference()
    margin = _unit_asymmetric_margin()
    budget = _unit_node_budget()
    family_weights = _unit_family_weights()
    calibration_sub = _unit_calibration_subthreshold()
    downsample = _unit_downsample_slowloris()
    tier1_offload = _unit_tier1_offload()
    return {"cost_preference": cost, "asymmetric_margin": margin,
            "node_budget": budget, "family_weights": family_weights,
            "calibration_subthreshold": calibration_sub,
            "downsample_slowloris": downsample,
            "tier1_offload": tier1_offload,
            "pass": bool(cost["pass"] and margin["pass"] and budget["pass"]
                         and family_weights["pass"]
                         and calibration_sub["pass"]
                         and downsample["pass"]
                         and tier1_offload["pass"])}


def _write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def _read_csv_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _run_bin(cmd):
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    return res


def run_parity(model_dir, heldout18, workdir, c_bin, c_tree_bin):
    model_dir = Path(model_dir)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    X18, _y, rows = ot.load_flows_csv(heldout18)
    n = len(rows)
    # flows12 temp for c_tree_eval (12 ingress cols by name).
    f12 = workdir / "heldout_flows12.csv"
    with open(f12, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(baselines.FEATURES12)
        for r in rows:
            w.writerow([r[c] for c in baselines.FEATURES12])
    # Zeroed-15-17 copy for unidir.
    heldout_unidir = workdir / "heldout_flows18_unidir.csv"
    X18z = X18.copy()
    X18z[:, 15] = 0
    X18z[:, 16] = 0
    X18z[:, 17] = 0
    with open(heldout_unidir, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(list(ot.FEATURE_NAMES) + ["expert_id"])
        for i, r in enumerate(rows):
            w.writerow([int(X18z[i, j]) for j in range(18)]
                       + [r.get("expert_id", "0")])
    result = {}
    # Calibration-aware parity: <model-dir>/calibration.json, when
    # present, carries per-direction sticky/threshold of the form
    # {"bidir": {"min_pkts_to_eval": int, "sticky_weight_x10": int,
    #            "tier2_vote_threshold": int}, "unidir": {...}}.
    # Only sticky/threshold enter this tier2 parity comparison;
    # min_pkts_to_eval is read when present (recorded in each
    # entry) but does not gate any row here: c_og_eval always
    # computes tier2 and the Python mirror below does the same.
    # Absent calibration keeps the defaults (20 / 0).
    # The chosen values are passed both to the c_og_eval CLI
    # (--sticky-weight-x10 / --tier2-threshold, accepted by
    # c_og_eval.c after its four positional args) and to the Python
    # eval_tier2_all mirror below.
    calibration = {}
    cal_path = model_dir / "calibration.json"
    if cal_path.is_file():
        with open(cal_path, encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            calibration = loaded

    def _calibration_values(direction):
        cfg = calibration.get(direction)
        if not isinstance(cfg, dict):
            cfg = {}
        min_pkts = cfg.get("min_pkts_to_eval")
        return (int(cfg.get("sticky_weight_x10", 20)),
                int(cfg.get("tier2_vote_threshold", 0)),
                (None if min_pkts is None else int(min_pkts)))

    def og_parity(key, t1_csv, t2_csv, flows_csv, Xuse,
                  sticky=20, threshold=0, min_pkts_to_eval=None):
        t1_nodes = ot.load_tier1_nodes(str(model_dir / t1_csv))
        t2_nodes = ot.load_tier2_nodes(str(model_dir / t2_csv))
        out_csv = workdir / ("c_og_out_%s.csv" % key)
        res = _run_bin([str(c_bin), str(model_dir / t1_csv),
                        str(model_dir / t2_csv), str(flows_csv),
                        str(out_csv),
                        "--sticky-weight-x10", str(int(sticky)),
                        "--tier2-threshold", str(int(threshold))])
        entry = {"rows": int(n), "c_rc": int(res.returncode),
                 "sticky_weight_x10": int(sticky),
                 "tier2_threshold": int(threshold),
                 "min_pkts_to_eval": (
                     None if min_pkts_to_eval is None
                     else int(min_pkts_to_eval))}
        if res.returncode != 0:
            entry["mismatches"] = -1
            entry["c_stderr_tail"] = (res.stderr or "")[-1000:]
            result[key] = entry
            return
        c_rows = _read_csv_rows(str(out_csv))
        if n == 0 or len(c_rows) != n:
            entry["mismatches"] = -1
            entry["diagnostic"] = "row count mismatch n=%d c_rows=%d" % (n, len(c_rows))
            result[key] = entry
            return
        mism = 0
        for i in range(n):
            feat = Xuse[i]
            expert = int(rows[i].get("expert_id", 0) or 0)
            # c_og_eval always computes tier2; mirror that exactly
            # (cascade short-circuit returns weighted=None on clear).
            pt1 = ot.eval_tier1_nodes(t1_nodes, feat)
            soft = ot.eval_tier2_all(t2_nodes, feat, expert,
                                      int(sticky), int(threshold))
            crow = c_rows[i]
            if (int(crow["tier1_class"]) != int(pt1)
                    or int(crow["tier2_class"]) != int(soft["is_attack"])
                    or int(crow["weighted_score"]) != int(soft["weighted_score"])
                    or int(crow["disagreement_flag"]) != int(soft["disagreement_flag"])):
                mism += 1
        entry["mismatches"] = int(mism)
        result[key] = entry

    (bidir_sticky, bidir_threshold, bidir_min_pkts) = \
        _calibration_values("bidir")
    (unidir_sticky, unidir_threshold, unidir_min_pkts) = \
        _calibration_values("unidir")
    og_parity("og_bidir", "ortho_bidir_tier1.csv", "ortho_bidir_tier2.csv",
              heldout18, X18, sticky=bidir_sticky,
              threshold=bidir_threshold,
              min_pkts_to_eval=bidir_min_pkts)
    og_parity("og_unidir", "ortho_unidir_tier1.csv",
              "ortho_unidir_tier2.csv", heldout_unidir, X18z,
              sticky=unidir_sticky, threshold=unidir_threshold,
              min_pkts_to_eval=unidir_min_pkts)

    def vanilla_parity(key, model_csv):
        nodes = []
        with open(model_dir / model_csv, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                nodes.append({
                    "feature_id": int(r["feature_id"]),
                    "is_leaf": int(r["is_leaf"]),
                    "leaf_class": int(r["leaf_class"]),
                    "left_child": int(r["left_child"]),
                    "right_child": int(r["right_child"]),
                    "threshold": int(r["threshold"])})
        out_csv = workdir / ("c_tree_out_%s.csv" % key)
        res = _run_bin([str(c_tree_bin), str(model_dir / model_csv),
                        str(f12), str(out_csv)])
        entry = {"rows": int(n), "c_rc": int(res.returncode)}
        if res.returncode != 0:
            entry["mismatches"] = -1
            entry["c_stderr_tail"] = (res.stderr or "")[-1000:]
            result[key] = entry
            return
        c_rows = _read_csv_rows(str(out_csv))
        if n == 0 or len(c_rows) != n:
            entry["mismatches"] = -1
            entry["diagnostic"] = "row count mismatch n=%d c_rows=%d" % (n, len(c_rows))
            result[key] = entry
            return
        mism = 0
        for i in range(n):
            pred = baselines.eval_vanilla_nodes(nodes, X18[i, :12])
            if int(c_rows[i]["pred_class"]) != int(pred):
                mism += 1
        entry["mismatches"] = int(mism)
        result[key] = entry

    vanilla_parity("vanilla", "vanilla.csv")
    vanilla_parity("advtrain", "advtrain.csv")
    return result


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["unit", "parity", "all"], default=None)
    p.add_argument("--model-dir", default=None)
    p.add_argument("--heldout18", default=None)
    p.add_argument("--workdir", default="/tmp/og_phase3_parity")
    p.add_argument("--c-bin", default=str(REPO / "data_plane" / "c_og_eval"))
    p.add_argument("--c-tree-bin",
                   default=str(REPO / "data_plane" / "c_tree_eval"))
    args = p.parse_args(argv)
    mode = args.mode
    if mode is None:
        mode = "all" if (args.model_dir and args.heldout18) else "unit"
    out = {}
    ok = True
    if mode in ("unit", "all"):
        out["unit"] = run_unit()
        ok = ok and bool(out["unit"]["pass"])
    if mode in ("parity", "all"):
        if not args.model_dir or not args.heldout18:
            print(json.dumps({"error": "parity requires --model-dir and --heldout18"}))
            return 2
        out["parity"] = run_parity(args.model_dir, args.heldout18,
                                   args.workdir, args.c_bin, args.c_tree_bin)
        for entry in out["parity"].values():
            if entry.get("mismatches") != 0:
                ok = False
    print(json.dumps(out, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
