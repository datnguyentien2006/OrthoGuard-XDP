#!/usr/bin/env python3
"""Phase 7D-1 alignment unit tests (T2).

Unit mode only (``--mode unit``): prints one JSON object
``{"unit": {..., "pass": bool}}`` and exits 0 iff every check passes,
1 otherwise. Stdlib + numpy; importing this module has no side
effects. Sibling style after ``test_phase7c_trainer.py``.

Checks:

1. ``gini_fuzz`` -- 200 seeded fuzz cases over
   ``ortho_trainer._best_split`` / ``_gini`` / ``_gini_from_counts``
   (minimal duplicate of the 7C pattern): gini outputs stay in
   [0, 0.5], every returned split score/gain is finite, and no
   returned gain is negative.

2. ``pareto_tier1`` -- Tier1 Pareto sweep in
   ``OrthoGuardTrainer.calibrate`` on the 7C demotion geometry
   (benign-safe ewma800/pkts30, benign-vulnerable ewma800/pkts10,
   far attacks, adjacent attacks ewma180): the Pareto table has
   4 eps rows with eps_scale = eps_frac * 20; the selected row
   matches an independent recomputation of the selection rule
   (feasible = perturbed_escape <= 0.05 and fastdrop <= 0.01;
   among feasible eps>0 max clean_offload, tie larger eps; else
   eps==0 feasible; else min violation); if the selected row is
   recorded feasible_tier1 then its escape/fastdrop satisfy the
   bounds; the demoted vulnerable leaf is not CLEAR_BENIGN in the
   final labels while the safe leaf stays CLEAR_BENIGN;
   clean_offload > 0; and per-leaf escape rates match an
   independent recomputation (perturbed copies routed through
   the tier1 tree, unweighted per-leaf fraction), demotion
   decisions match escape_rate > leaf_escape_budget, and the
   recorded overall perturbed escape matches the recomputed
   copies-in-clear-leaves fraction. The posterior
   W_copies / (W_copies + benign_rows) with copy weight 0.2 is
   recomputed only as a diagnostic (not a demotion input).

3. ``all_rows_calibration`` -- all-rows calibration regression:
   benign flows carry an early horizon (pkts5/win_bytes500) and a
   late horizon (pkts20/win_bytes2000); attack rows sit at
   pkts5/win_bytes2000. The leaf containing the late-horizon
   benign rows has an all-rows benign majority (weighted), and
   its final effective label is NOT CLEAR_ATTACK -- labeling
   reflects all-rows purity, not first-eval purity (the late leaf
   receives zero first-eval rows in this geometry).

4. ``og_select_action`` -- source assertion that
   ``data_plane/og_common.h`` defines ``og_select_action`` with
   the TLS port compare before the TCP mitigation-action return
   (and NULL fail-closed to HARD_DROP), plus a documented Python
   mirror of that helper over a cfg/key grid: TLS port match
   yields the TLS action (never ACTIVE unless tls_action is
   ACTIVE), non-matching TCP yields the TCP action, UDP yields
   HARD_DROP, and NULL cfg/key yields HARD_DROP.

5. ``advtrain_weighting`` -- ``train_single_tree`` on clean rows
   plus perturbed attack copies (7C single-tree geometry with
   adjacent attacks, AdvTrain spec: features 0..11, depth 8, not
   robust, lam=0), unweighted vs copies weighted 0.2: the
   weighted version has at least one intermediate leaf
   (0.05 < p_attack < 0.95).

6. ``regression_7c`` -- subprocess run of
   ``test_phase7c_trainer.py --mode unit`` via ``sys.executable``;
   exit code must be 0. If ``data_plane/c_og_eval`` (or
   ``c_tree_eval``) is missing this fails loudly, never skips.
"""

import argparse
import inspect
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ortho_trainer as ot  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
DATA_PLANE = REPO / "data_plane"
OG_COMMON_H = DATA_PLANE / "og_common.h"
TEST_7C = Path(__file__).resolve().parent / "test_phase7c_trainer.py"

SEED_GINI = 20261213

# Mirror of enum og_action in data_plane/og_common.h.
OG_ACT_PASS = 0
OG_ACT_HARD_DROP = 1
OG_ACT_ACTIVE_TEARDOWN = 2
OG_ACT_SOFT_RATE_LIMIT = 3
OG_ACT_SHADOW_ALERT = 4


def _gini_fuzz_unit():
    rng = np.random.default_rng(SEED_GINI)
    cases = 200
    direct_checks = 0
    gini_violations = 0
    splits_returned = 0
    negative_gains = 0
    nonfinite = 0
    min_gain = None

    def _track(g):
        nonlocal direct_checks, gini_violations
        direct_checks += 1
        gv = float(g)
        if not (0.0 <= gv <= 0.5) or not np.isfinite(gv):
            gini_violations += 1

    for i in range(cases):
        n = int(rng.integers(20, 121))
        X = np.stack([rng.integers(0, 1000, size=n) for _ in range(18)],
                     axis=1).astype(np.int64)
        p_atk = float(rng.random())
        y = (rng.random(n) < p_atk).astype(np.int64)
        noise = float(rng.random() * 0.5)
        y = np.where(rng.random(n) < noise, 1 - y, y)
        w = rng.uniform(0.5, 1.5, n) * (10.0 if i % 4 == 0 else 1.0)
        eps_scale = [0, 1, 5][i % 3]
        robust = (i % 2 == 0)
        a_cnt = int(rng.integers(-50, 500))
        b_cnt = int(rng.integers(-50, 500))
        _track(ot._gini_from_counts(a_cnt, b_cnt))
        _track(ot._gini_from_counts(
            (int(rng.integers(0, 1000)), int(rng.integers(0, 1000)))))
        _track(ot._gini(max(a_cnt, 0) + max(b_cnt, 0), b_cnt))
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
            "splits_returned": int(splits_returned),
            "negative_gain_count": int(negative_gains),
            "nonfinite_count": int(nonfinite),
            "min_returned_gain": min_gain,
            "pass": ok}


def _proto_row(ewma, pkts, duration):
    ewma = int(ewma)
    pkts = int(pkts)
    return np.array([
        ewma * pkts, ewma, max(40, ewma - 20), ewma + 20, 40, 0,
        pkts, int(duration), 500, 400, 600, 200, 20000, 2, 8, 10,
        15000, 150], dtype=np.int64)


def _make_tier1_cluster_data(seed):
    """7C demotion geometry (constant per cluster, seeded shuffle):
    benign-safe x200 ewma800/pkts30, benign-vulnerable x40
    ewma800/pkts10, far attack x20 ewma40/dur100000, adjacent
    attack x140 ewma180/dur5000."""
    rng = np.random.default_rng(int(seed))
    rows = []
    y = []
    fam = []

    def _add(count, ewma, pkts, label, fam_name, duration):
        base = _proto_row(ewma, pkts, duration)
        for _ in range(int(count)):
            rows.append(base.copy())
            y.append(int(label))
            fam.append(fam_name)

    _add(200, 800, 30, 0, "benign_normal", 5000)
    _add(40, 800, 10, 0, "benign_normal", 5000)
    _add(20, 40, 10, 1, "http_flood", 100000)
    _add(140, 180, 10, 1, "http_flood", 5000)
    X = np.array(rows, dtype=np.int64)
    yarr = np.array(y, dtype=np.int64)
    idx = rng.permutation(len(yarr))
    return X[idx], yarr[idx], [fam[int(i)] for i in idx]


def _make_single_tree_data(seed):
    """7C single-tree geometry (seeded subtype ranges; see
    test_phase7c_trainer._make_single_tree_data). Includes the
    adjacent-attack subtype A2 (ewma170-190, short duration)."""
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


def _pareto_tier1_unit():
    Xtr, ytr, ftr = _make_tier1_cluster_data(7001)
    Xc, yc, fc = _make_tier1_cluster_data(7002)
    trainer = ot.OrthoGuardTrainer(bidir=True, mtd=True, eps_t1=1.0,
                                   leaf_escape_budget=0.05)
    defaults_ok = bool(
        bool(getattr(trainer, "pareto", None)) is True
        and tuple(float(v) for v in trainer.eps_grid)
        == (0.0, 0.02, 0.05, 0.10))
    trainer.fit(Xtr, ytr, families=ftr)
    cal = trainer.calibrate(Xc, yc, fc)

    rows = list(cal.get("tier1_pareto") or [])
    grid_ok = bool(len(rows) == 4
                   and [float(r["eps_frac"]) for r in rows]
                   == [0.0, 0.02, 0.05, 0.10]
                   and [float(r["eps_scale"]) for r in rows]
                   == [0.0, 0.4, 1.0, 2.0])

    def _row_feasible(r):
        return bool(float(r["perturbed_escape"]) <= 0.05
                    and float(r["tier1_fast_drop_fpr"]) <= 0.01)

    def _expected_selection(all_rows):
        feas = [r for r in all_rows if _row_feasible(r)]
        if feas:
            return max(feas,
                       key=lambda r: (float(r["clean_offload"]),
                                      float(r["eps_frac"]))), True
        return min(all_rows,
                   key=lambda r: (float(r["violation"]),
                                  -float(r["clean_offload"]),
                                  -float(r["eps_frac"]))), False

    expected_row, expected_feasible = _expected_selection(rows)
    sel_frac = float(cal.get("eps_t1_frac"))
    sel_scale = float(cal.get("eps_t1_scale"))
    sel_row = None
    for r in rows:
        if float(r["eps_frac"]) == sel_frac and float(r["eps_scale"]) == sel_scale:
            sel_row = r
    selection_ok = bool(sel_row is not None
                        and float(expected_row["eps_frac"]) == sel_frac
                        and bool(cal.get("tier1_pareto_feasible"))
                        == bool(expected_feasible)
                        and bool(cal.get("pareto_feasible"))
                        == bool(expected_feasible))
    feasible_consistent = bool(
        not bool(cal.get("feasible_tier1"))
        or (float(sel_row["perturbed_escape"]) <= 0.05
            and float(sel_row["tier1_fast_drop_fpr"]) <= 0.01)) \
        if sel_row is not None else False

    leaf_ids = [i for i, nd in enumerate(trainer.tier1_nodes)
                if int(nd.get("is_leaf", 0))]
    effective = {int(i): int(trainer.tier1_nodes[i]["leaf_class"])
                 for i in leaf_ids}
    vuln_lid = int(ot._tier1_leaf_id(trainer.tier1_nodes,
                                     _proto_row(800, 10, 5000)))
    safe_lid = int(ot._tier1_leaf_id(trainer.tier1_nodes,
                                     _proto_row(800, 30, 5000)))
    vuln_not_clear = bool(vuln_lid >= 0 and effective.get(vuln_lid) != 0)
    safe_clear = bool(safe_lid >= 0 and effective.get(safe_lid) == 0)
    demoted = [int(v) for v in cal.get("demoted_leaves", [])]
    clear_leaves = [int(v) for v in cal.get("clear_benign_leaves", [])]
    escape_budget = float(trainer.leaf_escape_budget)

    chosen_min = int(cal.get("min_pkts_to_eval"))
    pert = ot.perturbed_attack_copies(Xc[yc == 1])
    pert_total = int(len(pert))
    pert_counts = Counter()
    for r in pert:
        pert_counts[int(ot._tier1_leaf_id(trainer.tier1_nodes, r))] += 1
    benign_by_leaf = Counter()
    for r, yy in zip(Xc, yc):
        if int(yy) == 0 and int(r[ot.IDX_WIN_PKTS]) >= chosen_min:
            benign_by_leaf[int(ot._tier1_leaf_id(trainer.tier1_nodes, r))] += 1

    # Independent escape-rate recomputation (Phase 7C semantics,
    # formerly called posterior_ok): route every perturbed copy
    # through the final tier1 tree and take the unweighted
    # per-leaf fraction pert_counts[leaf] / pert_total. A
    # pre-demotion CLEAR_BENIGN leaf must be demoted iff its
    # escape rate exceeds leaf_escape_budget; post-demotion
    # clear leaves are exactly the pre-demotion clear leaves
    # with rate <= budget, so recorded leaf_escape_rates keys
    # must equal demoted_leaves + clear_benign_leaves, every
    # demoted leaf must recompute to rate > budget (and no
    # longer be CLEAR_BENIGN), every clear leaf to rate <=
    # budget (and stay CLEAR_BENIGN), and the recorded overall
    # perturbed escape must equal copies in clear leaves/total.
    expected_rates = {
        int(lid): (float(pert_counts.get(int(lid), 0)) / float(pert_total)
                   if pert_total else 0.0)
        for lid in leaf_ids}
    recorded_rates = {}
    for k, v in (cal.get("leaf_escape_rates") or {}).items():
        recorded_rates[int(k)] = float(v)
    expected_clear_escape = (
        sum(float(pert_counts.get(int(lid), 0)) for lid in clear_leaves)
        / float(pert_total)) if pert_total else 0.0
    recorded_overall = float(cal.get("overall_perturbed_tier1_escape", -1.0))
    pre_demotion_clear = set(demoted) | set(clear_leaves)
    max_escape_diff = 0.0
    escape_ok = bool(
        recorded_rates and pert_total > 0
        and set(recorded_rates) == pre_demotion_clear
        and set(demoted).isdisjoint(set(clear_leaves))
        and abs(recorded_overall - float(expected_clear_escape)) <= 1e-9)
    for lid, rec_rate in recorded_rates.items():
        diff = abs(float(rec_rate) - float(expected_rates.get(int(lid), 0.0)))
        if diff > max_escape_diff:
            max_escape_diff = float(diff)
        if diff > 1e-9:
            escape_ok = False
    for lid in demoted:
        if not (float(expected_rates.get(int(lid), 0.0)) > escape_budget):
            escape_ok = False
        if int(effective.get(int(lid), 2)) == 0:
            escape_ok = False
    for lid in clear_leaves:
        if float(expected_rates.get(int(lid), 0.0)) > escape_budget:
            escape_ok = False
        if int(effective.get(int(lid), -1)) != 0:
            escape_ok = False

    # Diagnostic posterior recomputation (copy weight 0.2 vs
    # benign rows in leaf). Recorded for regression coverage
    # only; it is NOT the demotion criterion any more.
    recorded_diag = {}
    for k, v in ((cal.get("leaf_posteriors_diagnostic")
                  or cal.get("leaf_escape_posteriors") or {}).items()):
        recorded_diag[int(k)] = float(v)
    max_post_diff = 0.0
    posterior_diagnostic_ok = bool(recorded_diag)
    for lid in leaf_ids:
        w_copies = 0.2 * float(pert_counts.get(int(lid), 0))
        denom = w_copies + float(benign_by_leaf.get(int(lid), 0))
        expected_post = (w_copies / denom) if denom > 0 else 0.0
        if int(lid) not in recorded_diag:
            posterior_diagnostic_ok = False
            continue
        diff = abs(float(recorded_diag[int(lid)]) - float(expected_post))
        if diff > max_post_diff:
            max_post_diff = float(diff)
        if diff > 1e-9:
            posterior_diagnostic_ok = False

    ok = bool(defaults_ok and grid_ok and selection_ok
              and feasible_consistent and vuln_not_clear and safe_clear
              and escape_ok and posterior_diagnostic_ok
              and float(sel_row["clean_offload"]) > 0.0
              and float(cal.get("tier1_offload_eval", 0.0)) > 0.0)
    return {"defaults_ok": bool(defaults_ok),
            "eps_grid": [float(v) for v in trainer.eps_grid],
            "pareto_rows": [
                {"eps_frac": float(r["eps_frac"]),
                 "eps_scale": float(r["eps_scale"]),
                 "clean_offload": float(r["clean_offload"]),
                 "perturbed_escape": float(r["perturbed_escape"]),
                 "tier1_fast_drop_fpr": float(r["tier1_fast_drop_fpr"]),
                 "feasible": bool(r["feasible"]),
                 "demoted_leaves": [int(v) for v in r["demoted_leaves"]],
                 "clear_benign_leaves": [int(v) for v in r["clear_benign_leaves"]]}
                for r in rows],
            "grid_ok": bool(grid_ok),
            "selected_eps_frac": float(sel_frac),
            "selected_eps_scale": float(sel_scale),
            "expected_eps_frac": float(expected_row["eps_frac"]),
            "selection_ok": bool(selection_ok),
            "feasible_consistent": bool(feasible_consistent),
            "feasible_tier1": bool(cal.get("feasible_tier1")),
            "tier1_pareto_feasible": bool(cal.get("tier1_pareto_feasible")),
            "vulnerable_leaf": int(vuln_lid),
            "vulnerable_leaf_label": (int(effective[vuln_lid])
                                      if vuln_lid in effective else None),
            "demoted_leaves": demoted,
            "safe_leaf": int(safe_lid),
            "safe_leaf_label": (int(effective[safe_lid])
                                if safe_lid in effective else None),
            "escape_ok": bool(escape_ok),
            "escape_max_abs_diff": float(max_escape_diff),
            "leaf_escape_budget": float(escape_budget),
            "leaf_escape_rates": {str(k): float(v)
                                  for k, v in recorded_rates.items()},
            "expected_leaf_escape_rates": {
                str(k): float(v) for k, v in expected_rates.items()},
            "clear_benign_leaves": [int(v) for v in clear_leaves],
            "overall_perturbed_tier1_escape": float(recorded_overall),
            "expected_overall_perturbed_tier1_escape": float(
                expected_clear_escape),
            "posterior_diagnostic_ok": bool(posterior_diagnostic_ok),
            "posterior_diagnostic_max_abs_diff": float(max_post_diff),
            "leaf_posteriors_diagnostic": {str(k): float(v)
                                           for k, v in recorded_diag.items()},
            "clean_offload": float(sel_row["clean_offload"]),
            "tier1_offload_eval": float(cal.get("tier1_offload_eval", 0.0)),
            "pass": ok}


def _all_rows_unit():
    def _row(win_bytes, pkts):
        return np.array([int(win_bytes), 100, 80, 120, 40, 0, int(pkts),
                         5000, 500, 400, 600, 200, 20000, 2, 8, 10,
                         15000, 150], dtype=np.int64)

    tr_rows = []
    tr_y = []
    tr_fam = []

    def _tadd(count, r, label, fam_name):
        for _ in range(int(count)):
            tr_rows.append(r.copy())
            tr_y.append(int(label))
            tr_fam.append(fam_name)

    _tadd(60, _row(500, 5), 0, "benign_normal")
    _tadd(60, _row(2000, 20), 0, "benign_normal")
    _tadd(30, _row(2000, 5), 1, "http_flood")
    rng = np.random.default_rng(7101)
    Xtr = np.array(tr_rows, dtype=np.int64)
    ytr = np.array(tr_y, dtype=np.int64)
    idx = rng.permutation(len(ytr))
    Xtr = Xtr[idx]
    ytr = ytr[idx]
    ftr = [tr_fam[int(i)] for i in idx]

    rows = []
    y = []
    fam = []
    keys = []
    for k in range(30):
        rows.append(_row(500, 5))
        y.append(0)
        fam.append("benign_normal")
        keys.append("bf-%d" % k)
        rows.append(_row(2000, 20))
        y.append(0)
        fam.append("benign_normal")
        keys.append("bf-%d" % k)
    for k in range(30):
        rows.append(_row(2000, 5))
        y.append(1)
        fam.append("http_flood")
        keys.append("af-%d" % k)
    Xc = np.array(rows, dtype=np.int64)
    yc = np.array(y, dtype=np.int64)

    trainer = ot.OrthoGuardTrainer(bidir=True, mtd=True, eps_t1=1.0,
                                   leaf_escape_budget=0.05)
    trainer.fit(Xtr, ytr, families=ftr)
    cal = trainer.calibrate(Xc, yc, fam, flow_keys=keys)
    chosen_min = int(cal["min_pkts_to_eval"])

    late_row = _row(2000, 20)
    late_lid = int(ot._tier1_leaf_id(trainer.tier1_nodes, late_row))
    late_label = (int(trainer.tier1_nodes[late_lid]["leaf_class"])
                  if 0 <= late_lid < len(trainer.tier1_nodes) else None)

    weights = ot.family_sample_weights(fam, yc)
    wb = 0.0
    wa = 0.0
    raw = 0
    for i in range(len(yc)):
        if int(ot._tier1_leaf_id(trainer.tier1_nodes, Xc[i])) == late_lid:
            raw += 1
            if int(yc[i]) == 0:
                wb += float(weights[i])
            else:
                wa += float(weights[i])
    ben_frac = (wb / (wb + wa)) if (wb + wa) > 0 else 0.0

    groups = {}
    for i, k in enumerate(keys):
        groups.setdefault(k, []).append(i)
    first_in_late = 0
    first_total = 0
    for idxs in groups.values():
        best = None
        for i in idxs:
            if int(Xc[i, ot.IDX_WIN_PKTS]) >= chosen_min and (
                    best is None
                    or int(Xc[i, ot.IDX_WIN_PKTS])
                    < int(Xc[best, ot.IDX_WIN_PKTS])):
                best = i
        if best is not None:
            first_total += 1
            if int(ot._tier1_leaf_id(trainer.tier1_nodes, Xc[best])) == late_lid:
                first_in_late += 1

    evaluated_rows = int(cal.get("val", {}).get("evaluated_rows", -1))
    expected_evaluated = int(sum(
        1 for i in range(len(yc))
        if int(Xc[i, ot.IDX_WIN_PKTS]) >= chosen_min))
    ok = bool(late_lid >= 0 and late_label is not None and late_label != 1
              and raw >= 20 and ben_frac > 0.5
              and str(cal.get("calibration_row_semantics")) == "all-rows"
              and evaluated_rows == expected_evaluated)
    return {"cal_rows": int(len(yc)),
            "chosen_min_pkts": int(chosen_min),
            "late_leaf": int(late_lid),
            "late_leaf_label": late_label,
            "late_leaf_is_clear_attack": bool(late_label == 1),
            "late_leaf_all_rows": int(raw),
            "late_leaf_weighted_benign_fraction": float(ben_frac),
            "late_leaf_first_eval_rows": int(first_in_late),
            "first_eval_total": int(first_total),
            "evaluated_rows": int(evaluated_rows),
            "expected_evaluated_rows": int(expected_evaluated),
            "calibration_row_semantics": str(cal.get("calibration_row_semantics")),
            "pass": ok}


def _og_select_action_mirror(cfg, key):
    """Documented Python mirror of og_select_action in
    data_plane/og_common.h: NULL cfg/key -> HARD_DROP; TCP with
    tls_shared_port_be != 0 and dst_port == tls_shared_port_be ->
    tls_port_action; other TCP -> tcp_mitigation_action; any
    other protocol -> HARD_DROP."""
    if cfg is None or key is None:
        return OG_ACT_HARD_DROP
    if int(key["proto"]) == 6:
        if int(cfg["tls_shared_port_be"]) != 0 and int(key["dst_port"]) == int(cfg["tls_shared_port_be"]):
            return int(cfg["tls_port_action"])
        return int(cfg["tcp_mitigation_action"])
    return OG_ACT_HARD_DROP


def _og_select_action_unit():
    result = {"source_path": str(OG_COMMON_H)}
    if not OG_COMMON_H.is_file():
        result["pass"] = False
        result["error"] = "og_common.h missing at %s" % OG_COMMON_H
        return result
    text = OG_COMMON_H.read_text(encoding="utf-8", errors="replace")
    i_def = text.find("og_select_action(")
    # Scope token searches to the function body: the preceding
    # doc comment mentions the same tokens earlier in the file.
    body = text[i_def:i_def + 3000] if i_def >= 0 else ""

    def _bpos(tok):
        rel = body.find(tok)
        return (i_def + rel) if rel >= 0 else -1

    i_proto = _bpos("key->proto == 6")
    i_tls_cmp = _bpos("key->dst_port == cfg->tls_shared_port_be")
    i_tls_dis = _bpos("cfg->tls_shared_port_be != 0")
    i_tls_ret = _bpos("return cfg->tls_port_action")
    i_tcp_ret = _bpos("return cfg->tcp_mitigation_action")
    i_null = _bpos("!cfg || !key")
    source_ok = bool(i_def >= 0 and i_proto >= 0 and i_tls_cmp >= 0
                     and i_tls_dis >= 0 and i_tls_ret >= 0 and i_tcp_ret >= 0
                     and i_null >= 0
                     and i_def < i_proto < i_tls_cmp < i_tcp_ret
                     and i_tls_cmp < i_tls_ret < i_tcp_ret
                     and i_tls_dis < i_tls_cmp
                     and i_null < i_proto)
    result["source_positions"] = {
        "definition": int(i_def), "proto_tcp": int(i_proto),
        "tls_disabled_check": int(i_tls_dis), "tls_compare": int(i_tls_cmp),
        "tls_return": int(i_tls_ret), "tcp_return": int(i_tcp_ret),
        "null_check": int(i_null)}
    result["source_tls_before_tcp_ok"] = bool(source_ok)

    tls_token = 0x01BB
    cases = []
    mismatches = []

    def _check(name, cfg, key, expected):
        got = _og_select_action_mirror(cfg, key)
        cases.append({"name": name, "expected": int(expected),
                      "got": int(got)})
        if int(got) != int(expected):
            mismatches.append(name)

    tls_actions = [OG_ACT_PASS, OG_ACT_HARD_DROP,
                   OG_ACT_ACTIVE_TEARDOWN, OG_ACT_SOFT_RATE_LIMIT,
                   OG_ACT_SHADOW_ALERT]
    tcp_actions = [OG_ACT_ACTIVE_TEARDOWN, OG_ACT_HARD_DROP,
                   OG_ACT_SOFT_RATE_LIMIT]
    for ta in tls_actions:
        for ca in tcp_actions:
            cfg = {"tls_shared_port_be": tls_token,
                   "tls_port_action": int(ta),
                   "tcp_mitigation_action": int(ca)}
            _check("tls_match_ta%d_ca%d" % (ta, ca), cfg,
                   {"proto": 6, "dst_port": tls_token}, int(ta))
    for ca in tcp_actions:
        cfg = {"tls_shared_port_be": tls_token,
               "tls_port_action": OG_ACT_ACTIVE_TEARDOWN,
               "tcp_mitigation_action": int(ca)}
        _check("tcp_nonmatch_ca%d" % ca, cfg,
               {"proto": 6, "dst_port": 80}, int(ca))
    cfg0 = {"tls_shared_port_be": 0,
            "tls_port_action": OG_ACT_ACTIVE_TEARDOWN,
            "tcp_mitigation_action": OG_ACT_SOFT_RATE_LIMIT}
    _check("tls_disabled_tcp0", cfg0, {"proto": 6, "dst_port": 0},
           OG_ACT_SOFT_RATE_LIMIT)
    _check("tls_disabled_tcp443", cfg0, {"proto": 6, "dst_port": tls_token},
           OG_ACT_SOFT_RATE_LIMIT)
    cfg_active = {"tls_shared_port_be": tls_token,
                  "tls_port_action": OG_ACT_ACTIVE_TEARDOWN,
                  "tcp_mitigation_action": OG_ACT_ACTIVE_TEARDOWN}
    _check("udp_tls_port", cfg_active, {"proto": 17, "dst_port": tls_token},
           OG_ACT_HARD_DROP)
    _check("other_proto", cfg_active, {"proto": 1, "dst_port": tls_token},
           OG_ACT_HARD_DROP)
    _check("null_key", cfg_active, None, OG_ACT_HARD_DROP)
    _check("null_cfg", None, {"proto": 6, "dst_port": tls_token},
           OG_ACT_HARD_DROP)
    _check("null_both", None, None, OG_ACT_HARD_DROP)

    never_active_ok = True
    for c in cases:
        if c["name"].startswith("tls_match_"):
            ta = int(c["expected"])
            if int(c["got"]) == OG_ACT_ACTIVE_TEARDOWN and ta != OG_ACT_ACTIVE_TEARDOWN:
                never_active_ok = False

    ok = bool(source_ok and not mismatches and never_active_ok
              and len(cases) >= 20)
    result["mirror_cases"] = int(len(cases))
    result["mismatches"] = list(mismatches)
    result["never_active_unless_tls_active_ok"] = bool(never_active_ok)
    result["pass"] = ok
    return result


def _advtrain_weighting_unit():
    params = list(inspect.signature(ot.train_single_tree).parameters.keys())
    sig_ok = bool("sample_weight" in params)
    X, y = _make_single_tree_data(8001)
    Xp = ot.perturbed_attack_copies(X[y == 1])
    Xadv = np.vstack([X, Xp]).astype(np.int64)
    yadv = np.concatenate([y, np.ones(len(Xp), dtype=np.int64)])
    w_weighted = np.concatenate([
        np.ones(len(y), dtype=np.float64),
        np.full(len(Xp), 0.2, dtype=np.float64)])

    def _leaf_ps(tree):
        ps = []
        for nd in tree.nodes_:
            if int(nd.get("is_leaf", 0)) and float(nd.get("w_n", 0) or 0) > 0:
                ps.append(float(nd["w_attack"]) / float(nd["w_n"]))
        return ps

    tree_u = ot.train_single_tree(
        Xadv, yadv, allowed_features=list(range(12)),
        max_depth_edges=8, lam=0.0, robust=False, sample_weight=None)
    tree_w = ot.train_single_tree(
        Xadv, yadv, allowed_features=list(range(12)),
        max_depth_edges=8, lam=0.0, robust=False, sample_weight=w_weighted)
    ps_u = _leaf_ps(tree_u)
    ps_w = _leaf_ps(tree_w)
    inter_u = [float(p) for p in ps_u if 0.05 < float(p) < 0.95]
    inter_w = [float(p) for p in ps_w if 0.05 < float(p) < 0.95]
    ok = bool(sig_ok and inter_w)
    return {"signature_params": params,
            "sample_weight_param_ok": bool(sig_ok),
            "clean_rows": int(len(y)),
            "perturbed_copies": int(len(Xp)),
            "unweighted_leaf_p_attack": [round(float(p), 6) for p in ps_u],
            "weighted_leaf_p_attack": [round(float(p), 6) for p in ps_w],
            "unweighted_intermediate_count": int(len(inter_u)),
            "weighted_intermediate_count": int(len(inter_w)),
            "weighted_intermediate": [round(float(p), 6) for p in inter_w],
            "pass": ok}


def _resolve_binary(stem):
    plain = DATA_PLANE / stem
    exe = DATA_PLANE / (stem + ".exe")
    if sys.platform.startswith("win"):
        return exe if exe.is_file() else plain
    if plain.is_file():
        return plain
    if exe.is_file():
        return exe
    return plain


def _regression_7c_unit():
    c_og_eval = _resolve_binary("c_og_eval")
    c_tree_eval = _resolve_binary("c_tree_eval")
    info = {"c_og_eval": str(c_og_eval),
            "c_og_eval_exists": bool(c_og_eval.is_file()),
            "c_tree_eval": str(c_tree_eval),
            "c_tree_eval_exists": bool(c_tree_eval.is_file()),
            "test_7c": str(TEST_7C),
            "test_7c_exists": bool(TEST_7C.is_file())}
    if not c_og_eval.is_file():
        info["pass"] = False
        info["error"] = ("binary missing at %s (primary builds "
                         "data_plane/c_og_eval first)" % c_og_eval)
        return info
    if not c_tree_eval.is_file():
        info["pass"] = False
        info["error"] = ("binary missing at %s (primary builds "
                         "data_plane/c_tree_eval first)" % c_tree_eval)
        return info
    if not TEST_7C.is_file():
        info["pass"] = False
        info["error"] = "test_phase7c_trainer.py missing at %s" % TEST_7C
        return info
    started = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, str(TEST_7C), "--mode", "unit"],
            capture_output=True, text=True, timeout=900)
    except Exception as exc:
        info["pass"] = False
        info["error"] = "%s: %s" % (type(exc).__name__, exc)
        return info
    info["elapsed_seconds"] = float(time.time() - started)
    info["rc"] = int(proc.returncode)
    info["stderr_tail"] = (proc.stderr or "")[-2000:]
    sub_pass = {}
    parsed_ok = False
    try:
        lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
        payload = json.loads(lines[-1]) if lines else {}
        sub = payload.get("unit") or {}
        parsed_ok = bool(sub.get("pass"))
        for k, v in sub.items():
            if k == "pass":
                continue
            if isinstance(v, dict):
                sub_pass[str(k)] = bool(v.get("pass"))
    except Exception as exc:
        info["parse_error"] = "%s: %s" % (type(exc).__name__, exc)
    info["sub_pass"] = sub_pass
    info["parsed_unit_pass"] = bool(parsed_ok)
    info["pass"] = bool(int(proc.returncode) == 0 and parsed_ok)
    return info


def run_unit():
    unit = {}

    def _try(key, fn):
        try:
            unit[key] = fn()
        except Exception as exc:
            unit[key] = {"pass": False,
                         "error": "%s: %s" % (type(exc).__name__, exc)}

    _try("gini_fuzz", _gini_fuzz_unit)
    _try("pareto_tier1", _pareto_tier1_unit)
    _try("all_rows_calibration", _all_rows_unit)
    _try("og_select_action", _og_select_action_unit)
    _try("advtrain_weighting", _advtrain_weighting_unit)
    _try("regression_7c", _regression_7c_unit)
    keys = ["gini_fuzz", "pareto_tier1", "all_rows_calibration",
            "og_select_action", "advtrain_weighting", "regression_7c"]
    unit["pass"] = bool(all(bool(unit[k].get("pass")) for k in keys))
    return unit


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phase 7D-1 alignment tests (gini fuzz, Tier1 "
                    "Pareto, all-rows calibration, og_select_action, "
                    "AdvTrain weighting, 7C regression)")
    parser.add_argument("--mode", choices=["unit"], default="unit")
    args = parser.parse_args(argv)
    out = {"unit": run_unit()}
    print(json.dumps(out, sort_keys=True), flush=True)
    return 0 if out["unit"]["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
