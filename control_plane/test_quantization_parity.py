#!/usr/bin/env python3
"""Quantization parity gate: pure-Python integer tree vs C c_tree_eval.

Loads model.csv (flat sklearn node order exported by train_vanilla.py),
evaluates every flows.csv row with a pure-Python integer evaluator
(``feat <= threshold`` goes left), then runs the C evaluator binary
``c_tree_eval <model.csv> <flows.csv> <out.csv>`` on the same files and
compares prediction vectors element-by-element.

Prints one JSON aggregate to stdout and, if --out is given, also writes
it there. Exits 1 if any mismatch (or row-count disagreement) is found,
else 0. The experiment orchestrator treats a non-zero exit as a fatal
gate failure; no metric should be trusted past a failed parity gate.
"""

import argparse
import csv
import json
import subprocess
import sys
import tempfile
from pathlib import Path

FEATURES = [
    "pkt_count",
    "byte_count",
    "mean_pkt_len",
    "min_pkt_len",
    "max_pkt_len",
    "duration_us",
    "mean_iat_us",
    "min_iat_us",
    "max_iat_us",
    "syn_cnt",
    "psh_cnt",
    "ack_cnt",
]


def build_parser():
    parser = argparse.ArgumentParser(description="Python vs C tree quantization parity check")
    parser.add_argument("--model", default=None, help="model.csv path (required unless --self-test)")
    parser.add_argument("--flows", nargs="+", default=None,
                        help="one or more flows.csv paths (required unless --self-test)")
    parser.add_argument("--c-bin", default=None,
                        help="path to data_plane/c_tree_eval binary (required unless --self-test)")
    parser.add_argument("--out", default=None, help="optional JSON output path")
    parser.add_argument("--self-test", action="store_true",
                        help="run synthetic evaluator self-tests instead of parity comparison")
    return parser


def to_int(value):
    if value is None:
        raise ValueError("missing value")
    text = str(value).strip()
    if text == "":
        raise ValueError("empty value")
    try:
        return int(text)
    except ValueError:
        return int(float(text))


def load_model(path):
    """Return nodes as a list indexed by row order (node_id order)."""
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    nodes = []
    for row in rows:
        nodes.append({
            "node_id": to_int(row["node_id"]),
            "feature_id": to_int(row["feature_id"]),
            "is_leaf": to_int(row["is_leaf"]),
            "leaf_class": to_int(row["leaf_class"]),
            "left_child": to_int(row["left_child"]),
            "right_child": to_int(row["right_child"]),
            "threshold": to_int(row["threshold"]),
        })
    # Contract guarantees flat sklearn order with node_id == row index;
    # sort defensively so indexing by child id is correct either way.
    nodes.sort(key=lambda n: n["node_id"])
    return nodes


def eval_python(nodes, features):
    """Exact mirror of C/BPF og_eval_tree_array (common_defs.h): visits at
    most 8 nodes; out-of-range index, invalid feature id, or exhaustion
    without reaching a leaf all return class 0. No wraparound/fallback."""
    idx = 0
    for _step in range(8):
        if idx < 0 or idx >= len(nodes):
            return 0
        node = nodes[idx]
        if node["is_leaf"]:
            return node["leaf_class"]
        fid = node["feature_id"]
        if fid < 0 or fid >= 12:
            return 0
        if features[fid] <= node["threshold"]:
            idx = node["left_child"]
        else:
            idx = node["right_child"]
    return 0


def python_preds(nodes, flows_path):
    preds = []
    with open(flows_path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            features = [to_int(row[name]) for name in FEATURES]
            preds.append(eval_python(nodes, features))
    return preds


def c_preds(c_bin, model_path, flows_path):
    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".csv", prefix="og_parity_", dir="/tmp", delete=False
    )
    tmp_path = tmp.name
    tmp.close()
    try:
        proc = subprocess.run(
            [c_bin, model_path, flows_path, tmp_path],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                "c_tree_eval failed rc=%d for %s: %s" % (proc.returncode, flows_path, proc.stderr.strip()[-2000:])
            )
        preds = []
        with open(tmp_path, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                preds.append(to_int(row["pred_class"]))
        return preds
    finally:
        try:
            Path(tmp_path).unlink()
        except OSError:
            pass


def _synth_node(node_id, feature_id, is_leaf, leaf_class, left_child, right_child, threshold):
    return {
        "node_id": node_id,
        "feature_id": feature_id,
        "is_leaf": is_leaf,
        "leaf_class": leaf_class,
        "left_child": left_child,
        "right_child": right_child,
        "threshold": threshold,
    }


def _write_synth_model(path, nodes):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["node_id", "feature_id", "is_leaf", "leaf_class",
                         "left_child", "right_child", "threshold"])
        for node in sorted(nodes, key=lambda n: n["node_id"]):
            writer.writerow([node["node_id"], node["feature_id"], node["is_leaf"],
                             node["leaf_class"], node["left_child"], node["right_child"],
                             node["threshold"]])


def _write_synth_flows(path, feature_rows):
    header = (["src_ip", "dst_ip", "src_port", "dst_port", "proto"]
              + FEATURES + ["verdict", "eval_count"])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        for feats in feature_rows:
            writer.writerow(["10.10.1.2", "10.10.2.2", "40000", "8080", "tcp"]
                            + list(feats) + ["0", "0"])


def _run_self_test_case(tmpdir, name, nodes, feature_rows, expected, c_bin, failures):
    model_path = Path(tmpdir) / (name + "_model.csv")
    flows_path = Path(tmpdir) / (name + "_flows.csv")
    _write_synth_model(model_path, nodes)
    _write_synth_flows(flows_path, feature_rows)
    try:
        loaded_nodes = load_model(str(model_path))
    except Exception as exc:
        failures.append("%s python: load_model failed: %s" % (name, exc))
        return
    py_preds = [eval_python(loaded_nodes, list(feats)) for feats in feature_rows]
    if py_preds != expected:
        failures.append("%s python: expected %s got %s" % (name, expected, py_preds))
    if c_bin:
        try:
            c = c_preds(c_bin, str(model_path), str(flows_path))
        except Exception as exc:
            failures.append("%s c_tree_eval: failed: %s" % (name, exc))
            return
        if c != expected:
            failures.append("%s c_tree_eval: expected %s got %s" % (name, expected, c))


def run_self_test(c_bin):
    failures = []
    if not c_bin:
        print("test_quantization_parity --self-test: --c-bin absent; "
              "running python-only cases", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="og_parity_selftest_") as tmpdir:
        # (a) Chain of 8 internal nodes; the only leaf would be visit 9.
        # Both evaluators must exhaust the 8-visit budget and predict 0.
        chain = [_synth_node(i, 0, 0, 0, i + 1, i + 1, 0) for i in range(8)]
        chain.append(_synth_node(8, 0, 1, 1, 0, 0, 0))
        _run_self_test_case(tmpdir, "chain_leaf_at_visit9", chain,
                            [[0] * 12, [999] * 12], [0, 0], c_bin, failures)
        # (b) Invalid left-child index: left-going row must predict 0;
        # right-going row reaches the valid leaf class 1.
        invalid = [_synth_node(0, 0, 0, 0, 999, 1, 0),
                   _synth_node(1, 0, 1, 1, 0, 0, 0)]
        _run_self_test_case(tmpdir, "invalid_child_index", invalid,
                            [[0] + [0] * 11, [5] + [0] * 11], [0, 1], c_bin, failures)
        # (c) Normal depth-2 tree with known expected classes.
        normal = [
            _synth_node(0, 0, 0, 0, 1, 4, 100),
            _synth_node(1, 1, 0, 0, 2, 3, 1000),
            _synth_node(2, 0, 1, 0, 0, 0, 0),
            _synth_node(3, 0, 1, 1, 0, 0, 0),
            _synth_node(4, 0, 1, 1, 0, 0, 0),
        ]
        _run_self_test_case(
            tmpdir, "normal_depth2", normal,
            [[50, 500] + [0] * 10, [50, 1500] + [0] * 10, [150] + [0] * 11],
            [0, 1, 1], c_bin, failures)
    return failures


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        failures = run_self_test(args.c_bin)
        print(json.dumps({"self_test": True, "failures": failures}, sort_keys=True), flush=True)
        return 1 if failures else 0
    if not args.model or not args.flows or not args.c_bin:
        parser.error("--model, --flows and --c-bin are required unless --self-test is given")
    nodes = load_model(args.model)

    files_result = {}
    total_rows = 0
    total_mismatches = 0
    for flows_path in args.flows:
        py = python_preds(nodes, flows_path)
        c = c_preds(args.c_bin, args.model, flows_path)
        if len(py) != len(c):
            print(
                "test_quantization_parity: row count mismatch for %s python=%d c=%d"
                % (flows_path, len(py), len(c)),
                file=sys.stderr,
            )
            return 1
        mismatches = sum(1 for a, b in zip(py, c) if a != b)
        files_result[flows_path] = {"rows": len(py), "mismatches": mismatches}
        total_rows += len(py)
        total_mismatches += mismatches

    aggregate = {
        "files": files_result,
        "total_rows": total_rows,
        "mismatches": total_mismatches,
        "match_pct": (100.0 * (total_rows - total_mismatches) / total_rows) if total_rows else 100.0,
    }
    text = json.dumps(aggregate, sort_keys=True)
    print(text, flush=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(aggregate, indent=2, sort_keys=True))
            fh.write("\n")
    return 1 if total_mismatches > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
