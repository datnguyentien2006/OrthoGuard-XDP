#!/usr/bin/env python3
"""Train the Phase 1 vanilla baseline decision tree and export model.csv.

Consumes flow-feature CSVs dumped by data_plane/og_loader dump-flows
(benign files labelled 0, attack files labelled 1), trains a single
sklearn DecisionTreeClassifier(max_depth=8, random_state=42) on all
valid rows, and exports the tree in the exact flat contract consumed
by the C data plane:

  header: node_id,feature_id,is_leaf,leaf_class,left_child,right_child,threshold
  rows:   flat sklearn node order (node_id == row index)
          leaf:     feature_id=0, threshold=0, left_child=right_child=0
          internal: leaf_class=0,
                    threshold=int(math.floor(sklearn threshold))
                    (matching the C-side ``feat <= threshold`` test on
                    integer features; floors are exact for the
                    integer-valued dump features)

Stdout carries exactly one JSON summary object. Exits non-zero if
either class has no valid rows.
"""

import argparse
import csv
import json
import math
import sys
from pathlib import Path

import numpy as np
from sklearn.tree import DecisionTreeClassifier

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

MODEL_HEADER = ["node_id", "feature_id", "is_leaf", "leaf_class",
                "left_child", "right_child", "threshold"]


def build_parser():
    parser = argparse.ArgumentParser(description="Train vanilla decision tree, export model.csv")
    parser.add_argument("--benign", action="append", nargs="+", required=True,
                        help="benign flows.csv path(s); may repeat the flag")
    parser.add_argument("--attack", action="append", nargs="+", required=True,
                        help="attack flows.csv path(s); may repeat the flag")
    parser.add_argument("--out", required=True, help="output model.csv path")
    return parser


def flatten(groups):
    paths = []
    for group in groups or []:
        paths.extend(group)
    return paths


def to_int(value):
    """Parse an integer feature value; accept '123' and (via float) '123.0'."""
    if value is None:
        raise ValueError("missing value")
    text = str(value).strip()
    if text == "":
        raise ValueError("empty value")
    try:
        return int(text)
    except ValueError:
        return int(float(text))


def read_rows(paths, label, skipped_counter):
    rows = []
    for path in paths:
        with open(path, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                try:
                    features = [to_int(row[name]) for name in FEATURES]
                except (KeyError, TypeError, ValueError):
                    skipped_counter[0] += 1
                    continue
                rows.append((features, label))
    return rows


def main(argv=None):
    args = build_parser().parse_args(argv)
    benign_paths = flatten(args.benign)
    attack_paths = flatten(args.attack)

    skipped = [0]
    benign_rows = read_rows(benign_paths, 0, skipped)
    attack_rows = read_rows(attack_paths, 1, skipped)

    if not benign_rows or not attack_rows:
        print(
            "train_vanilla: need at least one valid row per class "
            "(benign=%d, attack=%d, skipped=%d)" % (len(benign_rows), len(attack_rows), skipped[0]),
            file=sys.stderr,
        )
        return 1

    all_rows = benign_rows + attack_rows
    X = np.array([r[0] for r in all_rows], dtype=np.int64)
    y = np.array([r[1] for r in all_rows], dtype=np.int64)

    clf = DecisionTreeClassifier(max_depth=8, random_state=42)
    clf.fit(X, y)
    tree = clf.tree_

    out_path = Path(args.out)
    if out_path.parent and str(out_path.parent) != "":
        out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(MODEL_HEADER)
        for node_id in range(tree.node_count):
            is_leaf = int(tree.children_left[node_id] == -1)
            if is_leaf:
                leaf_class = int(np.argmax(tree.value[node_id][0]))
                writer.writerow([node_id, 0, 1, leaf_class, 0, 0, 0])
            else:
                writer.writerow([
                    node_id,
                    int(tree.feature[node_id]),
                    0,
                    0,
                    int(tree.children_left[node_id]),
                    int(tree.children_right[node_id]),
                    int(math.floor(tree.threshold[node_id])),
                ])

    summary = {
        "train_benign_rows": len(benign_rows),
        "train_attack_rows": len(attack_rows),
        "train_skipped": skipped[0],
        "node_count": int(tree.node_count),
        "depth": int(clf.get_depth()),
        "classes": [int(c) for c in clf.classes_.tolist()],
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
