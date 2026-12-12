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


def run_unit():
    cost = _unit_cost_preference()
    margin = _unit_asymmetric_margin()
    budget = _unit_node_budget()
    return {"cost_preference": cost, "asymmetric_margin": margin,
            "node_budget": budget,
            "pass": bool(cost["pass"] and margin["pass"] and budget["pass"])}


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

    def og_parity(key, t1_csv, t2_csv, flows_csv, Xuse):
        t1_nodes = ot.load_tier1_nodes(str(model_dir / t1_csv))
        t2_nodes = ot.load_tier2_nodes(str(model_dir / t2_csv))
        out_csv = workdir / ("c_og_out_%s.csv" % key)
        res = _run_bin([str(c_bin), str(model_dir / t1_csv),
                        str(model_dir / t2_csv), str(flows_csv),
                        str(out_csv)])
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
            feat = Xuse[i]
            expert = int(rows[i].get("expert_id", 0) or 0)
            # c_og_eval always computes tier2; mirror that exactly
            # (cascade short-circuit returns weighted=None on clear).
            pt1 = ot.eval_tier1_nodes(t1_nodes, feat)
            soft = ot.eval_tier2_all(t2_nodes, feat, expert, 20, 0)
            crow = c_rows[i]
            if (int(crow["tier1_class"]) != int(pt1)
                    or int(crow["tier2_class"]) != int(soft["is_attack"])
                    or int(crow["weighted_score"]) != int(soft["weighted_score"])
                    or int(crow["disagreement_flag"]) != int(soft["disagreement_flag"])):
                mism += 1
        entry["mismatches"] = int(mism)
        result[key] = entry

    og_parity("og_bidir", "ortho_bidir_tier1.csv", "ortho_bidir_tier2.csv",
              heldout18, X18)
    og_parity("og_unidir", "ortho_unidir_tier1.csv",
              "ortho_unidir_tier2.csv", heldout_unidir, X18z)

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
