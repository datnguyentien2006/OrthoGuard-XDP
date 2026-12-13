#!/usr/bin/env python3
"""Phase 7B dataplane unit tests.

Unit mode only (``--mode unit``): prints one JSON object
``{"unit": {..., "pass": bool}}`` and exits 0 iff every check passes,
1 otherwise. Stdlib only; importing this module has no side effects.

Checks (contracts read from the Track-A sources, not assumed):

1. ``test_csum`` -- ``data_plane/c_og_eval --test-csum`` must print
   ``{"test_csum": {"cases": 100, "pass": true, "failed": 0}}`` and
   exit 0 (``data_plane/c_og_eval.c`` og_run_test_csum).

2. ``mtd_normalized_math`` -- v2 normalized tier2 consensus
   (``og_norm_consensus_v2`` in c_og_eval.c, mirrored by the BPF
   twin): sticky expert weight ``sw``, other experts ``ow``,
   both-zero weights default to 10/10,
   ``norm = trunc_toward_zero(weighted * 10 / (sw + 2*ow))`` over
   expert scores in [-100, 100]. The ``weighted_score`` output
   column now carries this norm_score and tier2_class is 1 exactly
   when norm >= --tier2-threshold (new normalized scale).
   Legacy mapping exercised here: --sticky-weight-x10 Wx maps to
   sw = Wx with ow = 10 fixed; --sticky-weight N sets sw directly
   and takes precedence over --sticky-weight-x10 regardless of
   argument order; --other-weight sets ow directly.
   Exact expert scores are driven through c_og_eval with balanced
   per-expert tier2 trees: expert e splits only on feature e
   (features 0/1/2 of flows18) over the integer range [-100, 100],
   so a flow carrying (s0, s1, s2) in those features yields exactly
   those expert leaf scores. Python reference and binary must agree
   on 100% of the random vectors.

3. ``vanilla_depth`` -- c_tree_eval depth parity
   (``data_plane/c_tree_eval.c`` + ``og_eval_tree_array`` in
   ``data_plane/common_defs.h``): at most 12 node visits (root plus
   up to 11 descents, VANILLA_MAX_DEPTH == OG_MAX_TREE_DEPTH == 12).
   A chain of 10 splits on feature 0 (pkt_count) with increasing
   thresholds plus a depth-8 chain are compared against a Python
   mirror of the 12-visit evaluator on random + boundary-targeted
   vectors, including vectors landing on the depth-8/9/10 leaves.

4. ``feature_disjointness`` -- the ``og_feature_id18`` enum in
   ``data_plane/og_common.h`` must be exactly ids 0..17 with
   V0 = {0..5}, V1 = {6..11}, V2 = {12..17} pairwise disjoint
   (union 18), and OG_WINDOW_PKTS must be defined as 32.

Binaries ``data_plane/c_og_eval`` / ``data_plane/c_tree_eval`` are
expected on disk (primary builds them first); a missing binary fails
the affected check loudly. On Windows with ELF (no-.exe) binaries
the binaries are invoked read-only through ``wsl.exe -e`` with
/mnt/<drive>/ path translation, which runs exactly the same binary.
"""

import argparse
import csv
import json
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DATA_PLANE = REPO / "data_plane"

SEED = 20261213
MAX_TREE_VISITS = 12  # VANILLA_MAX_DEPTH == OG_MAX_TREE_DEPTH (common_defs.h)

# v2 flows18 column order (og_feature_names18 in c_og_eval.c) + expert_id.
FEATURES18 = [
    "win_bytes", "ewma_pkt_len", "win_min_pkt_len", "win_max_pkt_len",
    "win_pkt_len_span", "win_small_pkt_cnt", "win_pkts",
    "win_duration_us", "ewma_iat_us", "win_min_iat_us",
    "win_max_iat_us", "win_iat_span_us", "handshake_rtt_us",
    "win_psh_cnt", "win_ack_cnt", "win_srv_pkts", "win_srv_bytes",
    "win_asym_ratio_x100",
]

# Phase-1 12-feature flows columns in feature_id order (c_tree_eval.c).
FEATURES12 = [
    "pkt_count", "byte_count", "mean_pkt_len", "min_pkt_len",
    "max_pkt_len", "duration_us", "mean_iat_us", "min_iat_us",
    "max_iat_us", "syn_cnt", "psh_cnt", "ack_cnt",
]

TIER1_HEADER = ["node_id", "feature_id", "is_leaf", "leaf_class",
                "left_child", "right_child", "threshold"]
TIER2_HEADER = ["expert_id", "node_id", "feature_id", "is_leaf",
                "leaf_class", "leaf_score", "left_child", "right_child",
                "threshold"]
TREE_HEADER = list(TIER1_HEADER)

EXPECTED_FEATURE18 = [
    ("OG18_WIN_BYTES", 0), ("OG18_EWMA_PKT_LEN", 1),
    ("OG18_WIN_MIN_PKT_LEN", 2), ("OG18_WIN_MAX_PKT_LEN", 3),
    ("OG18_WIN_PKT_LEN_SPAN", 4), ("OG18_WIN_SMALL_PKT_CNT", 5),
    ("OG18_WIN_PKTS", 6), ("OG18_WIN_DURATION_US", 7),
    ("OG18_EWMA_IAT_US", 8), ("OG18_WIN_MIN_IAT_US", 9),
    ("OG18_WIN_MAX_IAT_US", 10), ("OG18_WIN_IAT_SPAN_US", 11),
    ("OG18_HANDSHAKE_RTT_US", 12), ("OG18_WIN_PSH_CNT", 13),
    ("OG18_WIN_ACK_CNT", 14), ("OG18_WIN_SRV_PKTS", 15),
    ("OG18_WIN_SRV_BYTES", 16), ("OG18_WIN_ASYM_RATIO_X100", 17),
]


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


def _trunc_div(numer, denom):
    """C-style trunc-toward-zero integer division."""
    if denom == 0:
        raise ValueError("division by zero")
    quotient = abs(numer) // abs(denom)
    return quotient if (numer < 0) == (denom < 0) else -quotient


def _effective_weights(sw, ow):
    """C og_norm_consensus_v2: both-zero weights default to 10/10."""
    if sw == 0 and ow == 0:
        return 10, 10
    return sw, ow


def _weighted_sum(scores, sticky, sw, ow):
    sw_eff, ow_eff = _effective_weights(sw, ow)
    total = 0
    for idx, score in enumerate(scores):
        total += (sw_eff if idx == sticky else ow_eff) * score
    return total


def norm_score(scores, sticky, sw, ow):
    """Python mirror of og_norm_consensus_v2 (c_og_eval.c).

    norm = trunc_toward_zero(weighted * 10 / (sw + 2*ow)); the C
    unsigned-magnitude division is identical for total > 0. A sticky
    id outside 0..2 leaves every weight at ow, as in the C else
    branch.
    """
    if len(scores) != 3:
        raise ValueError("expected exactly 3 expert scores")
    sw_eff, ow_eff = _effective_weights(sw, ow)
    total = sw_eff + 2 * ow_eff
    if total == 0:
        return 0
    weighted = _weighted_sum(scores, sticky, sw, ow)
    return _trunc_div(weighted * 10, total)


def _write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)
    return path


def _missing_binary_error(binary):
    return ("binary missing at %s (primary builds data_plane "
            "binaries first)" % binary)


# ---------------------------------------------------------------- csum

def _unit_test_csum(c_bin):
    if not Path(c_bin).is_file():
        return {"pass": False, "binary": str(c_bin),
                "error": _missing_binary_error(c_bin)}
    proc = _run_binary(Path(c_bin), ["--test-csum"])
    parsed = {}
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict) and "test_csum" in obj:
                parsed = obj["test_csum"]
                break
    ok = bool(proc.returncode == 0 and parsed.get("cases") == 100
              and parsed.get("pass") is True
              and parsed.get("failed") == 0)
    return {"binary": str(c_bin), "rc": proc.returncode,
            "cases": parsed.get("cases"),
            "binary_pass": parsed.get("pass"),
            "failed": parsed.get("failed"),
            "stdout_tail": (proc.stdout or "")[-2000:],
            "stderr_tail": (proc.stderr or "")[-2000:],
            "pass": ok}


# ------------------------------------------------- MTD normalized math

def _score_tree_rows(feature_id, lo=-100, hi=100):
    """Balanced BST over [lo, hi] on one feature; leaf_score = value.

    Internal node threshold mid sends feat <= mid left ([lo, mid])
    and feat > mid right ([mid+1, hi]); leaves carry their exact
    integer value, so feeding feature == desired score yields that
    score. Returns (rows_in_index_order, deepest_edges).
    """
    def build(blo, bhi):
        if blo == bhi:
            return {"leaf_score": blo}
        mid = (blo + bhi) // 2
        return {"threshold": mid, "feature_id": feature_id,
                "left": build(blo, mid), "right": build(mid + 1, bhi)}

    root = build(lo, hi)
    ordered = []

    def visit(node):
        node["_idx"] = len(ordered)
        ordered.append(node)
        if "leaf_score" not in node:
            visit(node["left"])
            visit(node["right"])

    visit(root)

    def deepest_edges(node):
        if "leaf_score" in node:
            return 0
        return 1 + max(deepest_edges(node["left"]),
                       deepest_edges(node["right"]))

    rows = []
    for node in ordered:
        if "leaf_score" in node:
            score = node["leaf_score"]
            rows.append([feature_id, 1, 1 if score > 0 else 0, score,
                         0, 0, 0])
        else:
            rows.append([node["feature_id"], 0, 0, 0,
                         node["left"]["_idx"], node["right"]["_idx"],
                         node["threshold"]])
    # Reorder to tier2 field order with node_id filled in by caller:
    # [feature_id, is_leaf, leaf_class, leaf_score, left, right, thr]
    return rows, deepest_edges(root)


def _eval_tier2_flat(nodes, feats):
    """Mirror og_tier2_eval_array: max 10 visits, exhaustion -> 0."""
    idx = 0
    for _visit in range(10):
        if idx < 0 or idx >= len(nodes):
            return 0
        node = nodes[idx]
        if node[1]:
            score = node[3]
            return max(-100, min(100, score))
        if node[0] >= len(feats):
            return 0
        idx = node[4] if feats[node[0]] <= node[6] else node[5]
    return 0


def _run_c_og_eval(c_bin, workdir, tag, tier1_csv, tier2_csv,
                   flow_rows, flags):
    flows_csv = _write_csv(Path(workdir) / ("flows18_%s.csv" % tag),
                           FEATURES18 + ["expert_id"], flow_rows)
    out_csv = Path(workdir) / ("c_og_eval_out_%s.csv" % tag)
    cmd = [str(tier1_csv), str(tier2_csv), str(flows_csv), str(out_csv)]
    cmd += [str(f) for f in flags]
    proc = _run_binary(Path(c_bin), cmd)
    rows = []
    if proc.returncode == 0:
        with open(out_csv, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                rows.append((int(row["tier1_class"]),
                             int(row["tier2_class"]),
                             int(row["weighted_score"]),
                             int(row["disagreement_flag"])))
    return proc, rows


def _flow18(scores, sticky):
    vals = [0] * 18
    vals[0], vals[1], vals[2] = int(scores[0]), int(scores[1]), int(scores[2])
    return vals + [int(sticky)]


def _mtd_unit(c_bin):
    rng = random.Random(SEED)
    canon_scores = [-100, -100, 100]
    canon_weighted = _weighted_sum(canon_scores, 2, 30, 10)
    canon_norm = norm_score(canon_scores, 2, 30, 10)
    python_ok = bool(canon_weighted == 1000 and canon_norm == 200
                     and canon_norm > 0)

    # NoMTD identity (python-only): sw=ow=10 collapses the sticky
    # distinction; norm == trunc(weighted * 10 / 30) for any sticky,
    # where weighted is the C weighted sum sum(w_i * s_i) (= 10 *
    # sum(scores) at these weights).
    identity_trials = 1000
    identity_mismatches = 0
    identity_first = None
    for i in range(identity_trials):
        scores = [rng.randint(-100, 100) for _ in range(3)]
        sticky = i % 3
        expected = _trunc_div(
            _weighted_sum(scores, sticky, 10, 10) * 10, 30)
        got = norm_score(scores, sticky, 10, 10)
        if got != expected:
            identity_mismatches += 1
            if identity_first is None:
                identity_first = {"scores": scores, "sticky": sticky,
                                  "expected": expected, "got": got}
        # Sticky must be irrelevant under equal weights.
        for other_sticky in (0, 1, 2):
            if norm_score(scores, other_sticky, 10, 10) != expected:
                identity_mismatches += 1
    python_ok = bool(python_ok and identity_mismatches == 0)

    result = {
        "canonical_scores": canon_scores, "canonical_sticky": 2,
        "canonical_sw": 30, "canonical_ow": 10,
        "canonical_weighted": canon_weighted,
        "canonical_norm_expected": 200,
        "canonical_norm": canon_norm,
        "canonical_norm_positive": bool(canon_norm > 0),
        "nomtd_identity_trials": identity_trials,
        "nomtd_identity_mismatches": identity_mismatches,
        "nomtd_identity_first_mismatch": identity_first,
        "binary": str(c_bin),
        "python_reference_ok": python_ok,
    }
    if not Path(c_bin).is_file():
        result["pass"] = False
        result["error"] = _missing_binary_error(c_bin)
        return result

    # Balanced score trees per expert on features 0/1/2. Self-check
    # every integer in [-100, 100] maps to itself before using them.
    tier2_rows = []
    tree_selfcheck_mismatches = 0
    tree_selfcheck_first = None
    max_tree_edges = 0
    for expert in (0, 1, 2):
        flat, edges = _score_tree_rows(expert)
        max_tree_edges = max(max_tree_edges, edges)
        for value in range(-100, 101):
            feats = [0] * 18
            feats[expert] = value
            got_score = _eval_tier2_flat(flat, feats)
            if got_score != value:
                tree_selfcheck_mismatches += 1
                if tree_selfcheck_first is None:
                    tree_selfcheck_first = {
                        "expert": expert, "value": value,
                        "got": got_score}
        for node_id, row in enumerate(flat):
            tier2_rows.append([expert, node_id] + row)
    result["score_tree_max_depth_edges"] = max_tree_edges
    result["score_tree_max_visits"] = max_tree_edges + 1
    result["score_tree_selfcheck_values_per_expert"] = 201
    result["score_tree_selfcheck_mismatches"] = tree_selfcheck_mismatches
    result["score_tree_selfcheck_first_mismatch"] = tree_selfcheck_first
    tree_ok = bool(tree_selfcheck_mismatches == 0
                   and max_tree_edges + 1 <= 10)

    compared_total = 0
    compared_random = 0
    mismatches_total = 0
    first_mismatch = None
    invocations = {}

    def run_case(tag, specs, flags, sw, ow, random_count=0):
        """specs: list of (scores, sticky). Returns invocation dict."""
        nonlocal compared_total, compared_random, mismatches_total
        nonlocal first_mismatch
        flow_rows = [_flow18(scores, sticky) for scores, sticky in specs]
        proc, c_rows = _run_c_og_eval(
            c_bin, workdir, tag, tier1_csv, tier2_csv, flow_rows, flags)
        info = {"rc": proc.returncode, "flags": [str(f) for f in flags],
                "compared": 0, "mismatches": 0, "first_mismatch": None,
                "stderr_tail": (proc.stderr or "")[-2000:]}
        if proc.returncode != 0 or len(c_rows) != len(specs):
            info["mismatches"] = max(1, abs(len(c_rows) - len(specs)))
            info["pass"] = False
            mismatches_total += info["mismatches"]
            if first_mismatch is None:
                first_mismatch = {"tag": tag, "rc": proc.returncode,
                                  "c_rows": len(c_rows),
                                  "expected_rows": len(specs)}
            invocations[tag] = info
            return info
        for idx, ((scores, sticky), got_row) in enumerate(
                zip(specs, c_rows)):
            expected_norm = norm_score(scores, sticky, sw, ow)
            expected_t2 = 1 if expected_norm >= 0 else 0
            info["compared"] += 1
            compared_total += 1
            if random_count > 0 and idx >= len(specs) - random_count:
                compared_random += 1
            if idx == 0:
                info["first_got_weighted_score"] = got_row[2]
                info["first_got_tier2_class"] = got_row[1]
            if got_row[2] != expected_norm or got_row[1] != expected_t2:
                info["mismatches"] += 1
                mismatches_total += 1
                detail = {"tag": tag, "index": idx, "scores": list(scores),
                          "sticky": sticky, "expected_norm": expected_norm,
                          "expected_tier2_class": expected_t2,
                          "got_weighted_score": got_row[2],
                          "got_tier2_class": got_row[1]}
                if info["first_mismatch"] is None:
                    info["first_mismatch"] = detail
                if first_mismatch is None:
                    first_mismatch = detail
        info["pass"] = bool(info["mismatches"] == 0)
        invocations[tag] = info
        return info

    with tempfile.TemporaryDirectory(prefix="og_phase7b_mtd_") as tmp:
        workdir = Path(tmp)
        tier1_csv = _write_csv(workdir / "tier1_leaf0.csv", TIER1_HEADER,
                               [[0, 0, 1, 0, 0, 0, 0]])
        tier2_csv = _write_csv(workdir / "tier2_score_trees.csv",
                               TIER2_HEADER, tier2_rows)

        # Canonical case through the legacy --sticky-weight-x10 map:
        # Wx=30 -> sw=30, ow=10, so norm must be exactly +200.
        canon_x10 = run_case(
            "canonical_x10", [(canon_scores, 2)],
            ["--sticky-weight-x10", "30", "--tier2-threshold", "0"],
            30, 10, 0)

        # --sticky-weight takes precedence over --sticky-weight-x10:
        # x10=999 would give a very different norm; sticky=30 must win.
        precedence = run_case(
            "sticky_weight_precedence", [(canon_scores, 2)],
            ["--sticky-weight-x10", "999", "--sticky-weight", "30",
             "--other-weight", "10", "--tier2-threshold", "0"],
            30, 10, 0)

        # Both-zero weights default to 10/10 in the C consensus.
        both_zero = run_case(
            "both_zero_default",
            [(canon_scores, 2), ([100, 100, 100], 0),
             ([-100, 100, -100], 1)],
            ["--sticky-weight", "0", "--other-weight", "0",
             "--tier2-threshold", "0"],
            0, 0, 0)

        edge_specs = [
            ([-100, -100, 100], 2), ([100, 100, 100], 0),
            ([-100, -100, -100], 1), ([0, 0, 0], 2),
            ([100, -100, 0], 1), ([-1, 0, 1], 0), ([1, -1, 0], 2),
            ([100, -100, 100], 2), ([-100, 100, -100], 1),
        ]
        random_mtd_specs = [
            ([rng.randint(-100, 100) for _ in range(3)], i % 3)
            for i in range(600)]
        random_mtd = run_case(
            "random_mtd_sw30", edge_specs + random_mtd_specs,
            ["--sticky-weight", "30", "--other-weight", "10",
             "--tier2-threshold", "0"],
            30, 10, len(random_mtd_specs))

        random_nomtd_specs = [
            ([rng.randint(-100, 100) for _ in range(3)], i % 3)
            for i in range(300)]
        random_nomtd = run_case(
            "random_nomtd_sw10", random_nomtd_specs,
            ["--sticky-weight", "10", "--other-weight", "10",
             "--tier2-threshold", "0"],
            10, 10, len(random_nomtd_specs))

    result["canonical_x10_weighted_score"] = invocations.get(
        "canonical_x10", {}).get("first_got_weighted_score")
    result["canonical_x10_tier2_class"] = invocations.get(
        "canonical_x10", {}).get("first_got_tier2_class")
    result["canonical_x10_pass"] = bool(canon_x10.get("pass"))
    result["precedence_pass"] = bool(precedence.get("pass"))
    result["both_zero_default_pass"] = bool(both_zero.get("pass"))
    result["random_mtd_pass"] = bool(random_mtd.get("pass"))
    result["random_nomtd_pass"] = bool(random_nomtd.get("pass"))
    result["invocations"] = invocations
    result["tree_selfcheck_ok"] = tree_ok
    result["c_parity_compared"] = compared_total
    result["c_parity_random_vectors"] = compared_random
    result["c_parity_mismatches"] = mismatches_total
    result["c_parity_first_mismatch"] = first_mismatch
    result["pass"] = bool(
        python_ok and tree_ok and compared_random >= 500
        and mismatches_total == 0
        and canon_x10.get("pass") and precedence.get("pass")
        and both_zero.get("pass") and random_mtd.get("pass")
        and random_nomtd.get("pass"))
    return result


# ------------------------------------------------------- vanilla depth

def _chain_tree_nodes(thresholds):
    """Chain of len(thresholds) splits on feature 0.

    Internal node i: feat0 <= thresholds[i] ? left-leaf i :
    (internal i+1, or the final right leaf). Left leaf i has class
    i+1 and the final leaf class D+1, so every leaf is distinct.
    Node list is in flat index order: internals 0..D-1, leaves
    D..2D.
    """
    depth = len(thresholds)
    nodes = []
    for idx, thr in enumerate(thresholds):
        right = idx + 1 if idx + 1 < depth else 2 * depth
        nodes.append({"node_id": idx, "feature_id": 0, "is_leaf": 0,
                      "leaf_class": 0, "left_child": depth + idx,
                      "right_child": right, "threshold": thr})
    for idx in range(depth):
        nodes.append({"node_id": depth + idx, "feature_id": 0,
                      "is_leaf": 1, "leaf_class": idx + 1,
                      "left_child": 0, "right_child": 0,
                      "threshold": 0})
    nodes.append({"node_id": 2 * depth, "feature_id": 0, "is_leaf": 1,
                  "leaf_class": depth + 1, "left_child": 0,
                  "right_child": 0, "threshold": 0})
    return nodes


def _eval_tree12(nodes, feats):
    """Mirror og_eval_tree_array with the 12-visit bound.

    Returns (leaf_class, leaf_node_index_or_None, visits_used,
    depth_edges_to_leaf). Exhaustion / out-of-range / truncation all
    yield class 0 exactly as the C helper does.
    """
    idx = 0
    for visit in range(1, MAX_TREE_VISITS + 1):
        if idx < 0 or idx >= len(nodes):
            return (0, None, visit - 1, visit - 1)
        node = nodes[idx]
        if node["is_leaf"]:
            return (node["leaf_class"], idx, visit, visit - 1)
        if node["feature_id"] >= len(feats):
            return (0, None, visit, visit - 1)
        if feats[node["feature_id"]] <= node["threshold"]:
            idx = node["left_child"]
        else:
            idx = node["right_child"]
    return (0, None, MAX_TREE_VISITS, MAX_TREE_VISITS - 1)


def _run_tree_case(c_bin, workdir, tag, thresholds, total_rows, rng):
    nodes = _chain_tree_nodes(thresholds)
    model_csv = _write_csv(
        Path(workdir) / ("model_%s.csv" % tag), TREE_HEADER,
        [[n["node_id"], n["feature_id"], n["is_leaf"], n["leaf_class"],
          n["left_child"], n["right_child"], n["threshold"]]
         for n in nodes])

    targeted = []
    for thr in thresholds:
        targeted += [thr, thr + 1, thr - 1]
    targeted += [thresholds[-1] + 1, 10 ** 9, -10 ** 9, 0]
    targeted = list(dict.fromkeys(targeted))
    if len(targeted) > total_rows:
        targeted = targeted[:total_rows]
    random_values = [rng.randint(-20, thresholds[-1] + 20)
                     for _ in range(total_rows - len(targeted))]
    values = targeted + random_values

    flows_csv = _write_csv(
        Path(workdir) / ("flows12_%s.csv" % tag), FEATURES12,
        [[v] + [0] * 11 for v in values])
    out_csv = Path(workdir) / ("c_tree_eval_out_%s.csv" % tag)
    proc = _run_binary(Path(c_bin),
                       [str(model_csv), str(flows_csv), str(out_csv)])

    reference = [_eval_tree12(nodes, [v] + [0] * 11) for v in values]
    per_leaf_counts = {}
    counts_by_depth = {}
    max_visits = 0
    deepest_edges = -1
    for _cls, leaf_idx, visits, edges in reference:
        max_visits = max(max_visits, visits)
        deepest_edges = max(deepest_edges, edges)
        counts_by_depth[str(edges)] = counts_by_depth.get(str(edges), 0) + 1
        if leaf_idx is not None:
            key = str(leaf_idx)
            per_leaf_counts[key] = per_leaf_counts.get(key, 0) + 1
    leaf_indices = [n["node_id"] for n in nodes if n["is_leaf"]]
    all_leaves_reached = bool(
        all(per_leaf_counts.get(str(i), 0) > 0 for i in leaf_indices))
    deepest_leaf_count = counts_by_depth.get(str(deepest_edges), 0)

    mismatches = 0
    first_mismatch = None
    c_rows = []
    if proc.returncode == 0:
        with open(out_csv, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                c_rows.append(int(row["pred_class"]))
    if proc.returncode != 0 or len(c_rows) != len(values):
        mismatches = max(1, abs(len(c_rows) - len(values)))
        first_mismatch = {"rc": proc.returncode, "c_rows": len(c_rows),
                          "expected_rows": len(values)}
    else:
        for idx, (want, got) in enumerate(zip(reference, c_rows)):
            if want[0] != got:
                mismatches += 1
                if first_mismatch is None:
                    first_mismatch = {
                        "index": idx, "feature0": values[idx],
                        "expected_leaf_class": want[0],
                        "expected_leaf_node": want[1],
                        "expected_visits": want[2], "got": got}
    ok = bool(proc.returncode == 0 and mismatches == 0
              and len(c_rows) == len(values) and all_leaves_reached
              and deepest_edges == len(thresholds)
              and deepest_leaf_count > 0 and max_visits <= MAX_TREE_VISITS)
    return {"thresholds": list(thresholds), "splits": len(thresholds),
            "total_rows": len(values), "targeted_rows": len(targeted),
            "random_rows": len(random_values), "rc": proc.returncode,
            "compared": len(c_rows), "mismatches": mismatches,
            "first_mismatch": first_mismatch,
            "per_leaf_counts": per_leaf_counts,
            "counts_by_depth_edges": counts_by_depth,
            "deepest_depth_edges": deepest_edges,
            "deepest_leaf_count": deepest_leaf_count,
            "max_visits": max_visits, "all_leaves_reached": all_leaves_reached,
            "stderr_tail": (proc.stderr or "")[-2000:], "pass": ok}


def _vanilla_depth_unit(c_bin):
    result = {"binary": str(c_bin), "max_visits_bound": MAX_TREE_VISITS}
    if not Path(c_bin).is_file():
        result["pass"] = False
        result["error"] = _missing_binary_error(c_bin)
        return result
    rng = random.Random(SEED + 1)
    with tempfile.TemporaryDirectory(prefix="og_phase7b_tree_") as tmp:
        workdir = Path(tmp)
        case10 = _run_tree_case(
            c_bin, workdir, "depth10",
            [10, 20, 30, 40, 50, 60, 70, 80, 90, 100], 500, rng)
        case8 = _run_tree_case(
            c_bin, workdir, "depth8",
            [10, 20, 30, 40, 50, 60, 70, 80], 300, rng)
    depth_counts10 = case10.get("counts_by_depth_edges", {})
    result["depth10_case"] = case10
    result["depth8_case"] = case8
    result["depth8_leaf_count_in_depth10_tree"] = int(
        depth_counts10.get("8", 0))
    result["depth9_leaf_count_in_depth10_tree"] = int(
        depth_counts10.get("9", 0))
    result["depth10_leaf_count_in_depth10_tree"] = int(
        depth_counts10.get("10", 0))
    result["deepest_leaf_reached_count"] = int(
        case10.get("deepest_leaf_count", 0))
    result["truncation_check"] = (
        "deepest (depth-10) leaves reached %d times within the "
        "%d-visit bound (max_visits=%d); no truncation to class 0"
        % (case10.get("deepest_leaf_count", 0), MAX_TREE_VISITS,
           case10.get("max_visits", 0)))
    result["pass"] = bool(
        case10.get("pass") and case8.get("pass")
        and result["depth8_leaf_count_in_depth10_tree"] > 0
        and result["depth9_leaf_count_in_depth10_tree"] > 0
        and result["depth10_leaf_count_in_depth10_tree"] > 0
        and result["deepest_leaf_reached_count"] > 0)
    return result


# ------------------------------------------------- feature disjointness

def _feature_disjointness_unit():
    header_path = DATA_PLANE / "og_common.h"
    text = header_path.read_text(encoding="utf-8")
    match = re.search(r"enum\s+og_feature_id18\s*\{(.*?)\};", text,
                      re.DOTALL)
    entries = []
    if match:
        entries = [(name, int(value)) for name, value in re.findall(
            r"\b(OG18_[A-Z0-9_]+)\s*=\s*(-?\d+)", match.group(1))]
    parsed_ids = [value for _name, value in entries]
    v0 = sorted(v for v in parsed_ids if 0 <= v <= 5)
    v1 = sorted(v for v in parsed_ids if 6 <= v <= 11)
    v2 = sorted(v for v in parsed_ids if 12 <= v <= 17)
    set0, set1, set2 = set(v0), set(v1), set(v2)
    pairwise_disjoint = bool(not (set0 & set1) and not (set0 & set2)
                             and not (set1 & set2))
    union = set0 | set1 | set2
    window_match = re.search(
        r"^\s*#define\s+OG_WINDOW_PKTS\s+(-?\d+)\s*$", text, re.MULTILINE)
    window_pkts = int(window_match.group(1)) if window_match else None
    ok = bool(match and entries == EXPECTED_FEATURE18
              and parsed_ids == list(range(18))
              and set0 == set(range(0, 6)) and set1 == set(range(6, 12))
              and set2 == set(range(12, 18)) and pairwise_disjoint
              and union == set(range(18)) and len(union) == 18
              and window_pkts == 32)
    return {"header": str(header_path),
            "enum_names": [name for name, _v in entries],
            "enum_ids": parsed_ids,
            "v0_ids": v0, "v1_ids": v1, "v2_ids": v2,
            "pairwise_disjoint": pairwise_disjoint,
            "union_size": len(union),
            "union_ids": sorted(union),
            "og_window_pkts": window_pkts,
            "pass": ok}


# ------------------------------------------------------------------ main

def run_unit(c_og_eval=None, c_tree_eval=None):
    unit = {}

    def _try(key, fn):
        try:
            unit[key] = fn()
        except Exception as exc:  # fail loudly, never as a pass
            unit[key] = {"pass": False,
                         "error": "%s: %s" % (type(exc).__name__, exc)}

    _try("test_csum", lambda: _unit_test_csum(c_og_eval))
    _try("mtd_normalized_math", lambda: _mtd_unit(c_og_eval))
    _try("vanilla_depth", lambda: _vanilla_depth_unit(c_tree_eval))
    _try("feature_disjointness", _feature_disjointness_unit)
    keys = ["test_csum", "mtd_normalized_math", "vanilla_depth",
            "feature_disjointness"]
    unit["pass"] = bool(all(bool(unit[k].get("pass")) for k in keys))
    return unit


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phase 7B dataplane tests (csum, MTD norm parity, "
                    "vanilla depth, feature disjointness)")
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