#!/usr/bin/env python3
"""Phase 4.5B trainer unit tests + Python-vs-C parity gate.

Unit mode: Tier-1 ingress-only restriction (features 0..14),
MCC/precision/recall/F1 math, calibration at alpha_fpr=0.05 with
sub-threshold accounting, and Phase-4.5B family weights.
Parity mode: compare Python mirrors against c_og_eval (OrthoGuard
bidir/unidir trained models) and c_tree_eval (Vanilla/AdvTrain) on
held-out flows, mirroring test_phase3_trainer.py.
"""

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import baselines  # noqa: E402
import ortho_trainer as ot  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def _close(a, b):
    return abs(float(a) - float(b)) <= 1e-9


def _tier1_ingress_case(bidir):
    # Only features 15..17 separate the classes (benign 0, attack
    # 999); features 0..14 are paired-identical between a benign
    # row and its attack counterpart, so they carry no signal.
    n = 60
    X = np.zeros((2 * n, 18), dtype=np.int64)
    y = np.array([0] * n + [1] * n, dtype=np.int64)
    base = (np.arange(n)[:, None] % 7) * 10 + np.arange(15)[None, :]
    X[:n, :15] = base
    X[n:, :15] = base
    X[n:, 15] = 999
    X[n:, 16] = 999
    X[n:, 17] = 999
    trainer = ot.OrthoGuardTrainer(bidir=bool(bidir))
    trainer.fit(X, y)
    allowed = getattr(trainer.tier1_tree, "allowed_features", None)
    allowed_list = ([] if allowed is None
                    else [int(v) for v in list(allowed)])
    internal = [int(nd["feature_id"]) for nd in trainer.tier1_nodes
                if not int(nd["is_leaf"])]
    if allowed is not None:
        allowed_ok = bool(allowed_list == list(range(15)))
    else:
        allowed_ok = bool(all(f < 15 for f in internal))
    nodes_ok = bool(all(f < 15 for f in internal))
    return {"bidir": bool(bidir),
            "allowed_features": allowed_list,
            "internal_features": internal,
            "tier1_nodes": int(len(trainer.tier1_nodes)),
            "allowed_ok": allowed_ok, "nodes_ok": nodes_ok,
            "pass": bool(allowed_ok and nodes_ok)}


def _unit_tier1_ingress_only():
    bidir_case = _tier1_ingress_case(True)
    unidir_case = _tier1_ingress_case(False)
    return {"bidir": bidir_case, "unidir": unidir_case,
            "pass": bool(bidir_case["pass"] and unidir_case["pass"])}


def _unit_mcc_math():
    main = ot.precision_recall_f1_mcc(90, 10, 990, 10)
    zero = ot.precision_recall_f1_mcc(0, 0, 10, 0)
    perfect = ot.precision_recall_f1_mcc(50, 0, 50, 0)
    wrapper = {"main": float(ot.mcc_from_counts(90, 10, 990, 10)),
               "zero": float(ot.mcc_from_counts(0, 0, 10, 0)),
               "perfect": float(ot.mcc_from_counts(50, 0, 50, 0))}
    ok = bool(_close(main["precision"], 0.9)
              and _close(main["recall"], 0.9)
              and _close(main["f1"], 0.9)
              and _close(main["mcc"], 0.89)
              and _close(zero["precision"], 0.0)
              and _close(zero["recall"], 0.0)
              and _close(zero["f1"], 0.0)
              and _close(zero["mcc"], 0.0)
              and _close(perfect["precision"], 1.0)
              and _close(perfect["recall"], 1.0)
              and _close(perfect["f1"], 1.0)
              and _close(perfect["mcc"], 1.0)
              and _close(wrapper["main"], main["mcc"])
              and _close(wrapper["zero"], zero["mcc"])
              and _close(wrapper["perfect"], perfect["mcc"]))
    return {"main_case": main, "zero_denominator": zero,
            "perfect_case": perfect, "mcc_from_counts": wrapper,
            "pass": ok}


def _unit_calibration_alpha_and_subthreshold():
    # Separable by mean_pkt_len (idx2): benign@100, attack@300,
    # pkt_count (idx0) = 10 everywhere. Tier-1 leaves are pure, so
    # calibration at alpha_fpr=0.05 is feasible and the sweep
    # (thresholds 10..300) keeps tier2_vote_threshold in range.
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
        (100, "benign_normal", 0, 30), (100, "benign_3g", 0, 20),
        (300, "slowloris", 1, 15), (300, "http_flood", 1, 10),
        (300, "tls_c2", 1, 10),
    ]
    val_specs = [
        (100, "benign_normal", 0, 20), (100, "benign_3g", 0, 20),
        (300, "slowloris", 1, 10), (300, "http_flood", 1, 10),
        (300, "tls_c2", 1, 10),
    ]
    X_train, y_train, train_families = _build(train_specs)
    X_val, y_val, val_families = _build(val_specs)
    val_experts = np.zeros((len(y_val),), dtype=np.int64)
    val_flow_keys = ["cal45b-%04d" % i for i in range(len(y_val))]
    trainer = ot.OrthoGuardTrainer(bidir=True)
    trainer.fit(X_train, y_train, families=train_families)
    cal = trainer.calibrate(X_val, y_val, val_families, val_experts,
                            flow_keys=val_flow_keys, alpha_fpr=0.05)
    threshold = int(cal["tier2_vote_threshold"])
    min_pkts = int(cal["min_pkts_to_eval"])
    chosen_t2_list = [c for c in trainer.calibration_["tier2_candidates"]
                      if int(c["threshold"]) == threshold]
    chosen_t2 = chosen_t2_list[0] if chosen_t2_list else {}
    sub_row = np.zeros((18,), dtype=np.int64)
    sub_row[0] = min_pkts - 1
    sub_result = trainer.predict_cascade(sub_row, 0)
    fpr_ok = bool(float(chosen_t2.get("fpr_normal", 1.0)) <= 0.05 + 1e-12
                  and float(chosen_t2.get("fpr_3g", 1.0)) <= 0.05 + 1e-12)
    sub_ok = bool(min_pkts in (4, 5, 6) and int(sub_result[1]) == 0
                  and sub_result[2] is None)
    evidence = {"alpha_fpr": 0.05,
                "feasible_tier1": bool(cal["feasible_tier1"]),
                "feasible_tier2": bool(cal["feasible_tier2"]),
                "tier2_vote_threshold": threshold,
                "min_pkts_to_eval": min_pkts,
                "tier2_fpr_normal": float(chosen_t2.get("fpr_normal", 0.0)),
                "tier2_fpr_3g": float(chosen_t2.get("fpr_3g", 0.0)),
                "subthreshold_result": [int(sub_result[0]),
                                        int(sub_result[1]),
                                        sub_result[2], int(sub_result[3])]}
    ok = bool(cal["feasible_tier1"] and cal["feasible_tier2"]
              and 10 <= threshold <= 300 and fpr_ok and sub_ok)
    evidence["pass"] = ok
    return evidence


def _unit_family_weights_45b():
    # benign_normal x40, benign_3g x40, benign_chaos x20,
    # benign_real x20 (benign 120); http_flood x30, tls_c2 x10,
    # slow_headers x20, malware_real x20 (attack 80); n=200.
    # Current bucket logic pools every benign_* except benign_3g
    # into the benign_normal bucket, so normal+chaos+real pooled
    # share the 0.625 benign bucket with one constant per-row
    # weight; benign_3g holds 0.375. Attack families share equally.
    families = (["benign_normal"] * 40 + ["benign_3g"] * 40
                + ["benign_chaos"] * 20 + ["benign_real"] * 20
                + ["http_flood"] * 30 + ["tls_c2"] * 10
                + ["slow_headers"] * 20 + ["malware_real"] * 20)
    y = np.array([0] * 120 + [1] * 80, dtype=np.int64)
    w = ot.family_sample_weights(families, y)
    segments = {
        "benign_normal": w[0:40], "benign_3g": w[40:80],
        "benign_chaos": w[80:100], "benign_real": w[100:120],
        "http_flood": w[120:150], "tls_c2": w[150:160],
        "slow_headers": w[160:180], "malware_real": w[180:200],
    }
    benign_sum = float(w[y == 0].sum())
    attack_sum = float(w[y == 1].sum())
    pooled = np.concatenate([segments["benign_normal"],
                             segments["benign_chaos"],
                             segments["benign_real"]])
    pooled_sum = float(pooled.sum())
    shares = {}
    for fam in ("http_flood", "tls_c2", "slow_headers", "malware_real"):
        shares[fam] = (float(segments[fam].sum()) / attack_sum
                       if attack_sum > 0 else 0.0)
    constant_within_label = bool(all(
        float(seg.max()) - float(seg.min()) <= 1e-12
        for seg in segments.values()))
    pooled_constant = bool(float(pooled.max()) - float(pooled.min()) <= 1e-12)
    ok = bool(_close(benign_sum, 100.0) and _close(attack_sum, 100.0)
              and _close(benign_sum, len(y) / 2.0)
              and _close(attack_sum, len(y) / 2.0)
              and _close(float(segments["benign_3g"].sum()) / benign_sum, 0.375)
              and _close(pooled_sum / benign_sum, 0.625)
              and constant_within_label and pooled_constant
              and all(_close(v, 0.25) for v in shares.values()))
    return {"benign_weight_sum": benign_sum,
            "attack_weight_sum": attack_sum,
            "benign_3g_share_of_benign": float(
                segments["benign_3g"].sum()) / benign_sum,
            "pooled_normal_bucket_share_of_benign": pooled_sum / benign_sum,
            "benign_3g_per_row": float(segments["benign_3g"][0]),
            "pooled_per_row": float(pooled[0]),
            "attack_family_shares": shares,
            "constant_within_label": constant_within_label,
            "pooled_per_row_constant": pooled_constant,
            "pass": bool(ok)}


def run_unit():
    tier1 = _unit_tier1_ingress_only()
    mcc = _unit_mcc_math()
    calibration = _unit_calibration_alpha_and_subthreshold()
    family_weights = _unit_family_weights_45b()
    return {"tier1_ingress_only": tier1, "mcc_math": mcc,
            "calibration_alpha_and_subthreshold": calibration,
            "family_weights_45b": family_weights,
            "pass": bool(tier1["pass"] and mcc["pass"]
                         and calibration["pass"]
                         and family_weights["pass"])}


def _read_csv_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _run_bin(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300)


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
    # present, carries per-direction sticky/threshold/min_pkts as
    # {"bidir": {...}, "unidir": {...}}. c_og_eval always computes
    # tier2, so min_pkts is recorded but does not gate rows here.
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
            entry["diagnostic"] = ("row count mismatch n=%d c_rows=%d"
                                   % (n, len(c_rows)))
            result[key] = entry
            return
        mism = 0
        for i in range(n):
            feat = Xuse[i]
            expert = int(rows[i].get("expert_id", 0) or 0)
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
            entry["diagnostic"] = ("row count mismatch n=%d c_rows=%d"
                                   % (n, len(c_rows)))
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
    p.add_argument("--mode", choices=["unit", "parity", "all"], default="all")
    p.add_argument("--model-dir", default="models/phase45b")
    p.add_argument("--heldout18", default=None)
    p.add_argument("--workdir", default="/tmp/og_phase45b_parity")
    p.add_argument("--c-bin", default=str(REPO / "data_plane" / "c_og_eval"))
    p.add_argument("--c-tree-bin",
                   default=str(REPO / "data_plane" / "c_tree_eval"))
    args = p.parse_args(argv)
    heldout18 = args.heldout18
    if heldout18 is None:
        heldout18 = str(Path(args.model_dir) / "heldout_flows18.csv")
    out = {}
    ok = True
    if args.mode in ("unit", "all"):
        out["unit"] = run_unit()
        ok = ok and bool(out["unit"]["pass"])
    if args.mode in ("parity", "all"):
        out["parity"] = run_parity(args.model_dir, heldout18,
                                   args.workdir, args.c_bin, args.c_tree_bin)
        for entry in out["parity"].values():
            if entry.get("mismatches") != 0 or entry.get("c_rc") != 0:
                ok = False
    print(json.dumps(out, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
