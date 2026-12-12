#!/usr/bin/env python3
"""Phase 2 dataplane parity test: pure-Python mirror vs C c_og_eval.

Stdlib only. Importing this module has NO side effects (all execution is
behind the ``__main__`` guard); experiments/run_phase2_verify.py imports
the generator helpers below via importlib.util.spec_from_file_location.

Contracts mirrored exactly (Phase 2 og_loader / c_og_eval spec):

- Tier1 CSV header ``node_id,feature_id,is_leaf,leaf_class,left_child,
  right_child,threshold`` (leaf 0 benign / 1 attack / 2 uncertain; max
  32 nodes/bank; traversal max 4 node visits, exhaustion -> 2).
  ``feat <= threshold`` goes left.
- Tier2 CSV header ``expert_id,node_id,feature_id,is_leaf,leaf_class,
  leaf_score,left_child,right_child,threshold`` (per-expert sequential
  node_ids restarting at 0 for each expert; leaf_score in [-100, 100];
  max 10 visits/expert, exhaustion -> score 0 / class 0).
- Consensus: sticky weight x10 (default 20) on the flow's expert_id, 10
  on the other two experts; ``weighted = trunc_toward_zero(sum(w*score)
  / 10)``; tier2 class is attack (1) iff ``weighted >= threshold``
  (default 0); disagreement = the three expert leaf classes are not all
  equal.
- c_og_eval CLI: ``c_og_eval <tier1.csv> <tier2.csv> <flows18.csv>
  <out.csv> [--sticky-weight-x10 N] [--tier2-threshold N]``; out header
  ``tier1_class,tier2_class,weighted_score,disagreement_flag``.

Visit-bound accounting (verified by hand for every tree below): a
"visit" is one node examined, root = visit 1, so a leaf at level L is
reached on visit L (depth in edges = L - 1). Tier1 leaves sit at visits
2-4 (bound 4); tier2 leaves sit at level 10 = visit 10 (bound 10, depth
in edges 9 -- the "depth10" naming refers to levels, not edges).

main() writes the test models + a synthetic flows18.csv, runs c_og_eval,
compares all four outputs per row against the Python mirror, prints one
JSON aggregate, and exits 1 on any mismatch or missing coverage branch.
It also runs an empty-field og-bench loader rejection check when the
loader and tier1/tier2 objects exist (skipped, not failed, otherwise).
"""

import argparse
import csv
import json
import random
import subprocess
import sys
from pathlib import Path

# 18-feature order (flows18 / c_og_eval input columns, expert_id last).
FEATURES = [
    "pkt_count",        # 0
    "byte_count",       # 1
    "mean_pkt_len",     # 2
    "min_pkt_len",      # 3
    "max_pkt_len",      # 4
    "duration_us",      # 5
    "mean_iat_us",      # 6
    "min_iat_us",       # 7
    "max_iat_us",       # 8
    "syn_cnt",          # 9
    "psh_cnt",          # 10
    "ack_cnt",          # 11
    "pkt_len_span",     # 12
    "iat_span_us",      # 13
    "small_pkt_cnt",    # 14
    "srv_pkts",         # 15
    "srv_bytes",        # 16
    "asym_ratio_x100",  # 17
]

TIER1_HEADER = ["node_id", "feature_id", "is_leaf", "leaf_class",
                "left_child", "right_child", "threshold"]
TIER2_HEADER = ["expert_id", "node_id", "feature_id", "is_leaf",
                "leaf_class", "leaf_score", "left_child", "right_child",
                "threshold"]

# Tier2 expert feature subsets, cycled by level (level 1 first).
EXPERT_SUBSETS = {
    0: [2, 12, 14, 1],        # A: size features
    1: [6, 13, 5, 0],         # B: timing features
    2: [15, 17, 9, 10, 16],   # C: bidir/flags features
}
# One threshold per tier2-relevant feature (same at every level checking
# that feature). Synthetic templates use 0 / exact-threshold / very
# large values relative to these so every path is predictable by hand.
TIER2_THRESHOLDS = {
    0: 100,       # pkt_count
    1: 10000,     # byte_count
    2: 500,       # mean_pkt_len
    5: 1000000,   # duration_us
    6: 100000,    # mean_iat_us
    9: 2,         # syn_cnt
    10: 5,        # psh_cnt
    12: 500,      # pkt_len_span
    13: 100000,   # iat_span_us
    14: 10,       # small_pkt_cnt
    15: 50,       # srv_pkts
    16: 50000,    # srv_bytes
    17: 5000,     # asym_ratio_x100
}
TIER2_LEAF_SCORES = [-80, -20, 20, 80]  # by leaf_index % 4; cls = score > 0
TIER2_LEVELS = 10           # levels; leaves at level 10 = visit 10
TIER2_NODES_PER_EXPERT = 1023  # full balanced tree, 2**10 - 1


def _tier1_node(node_id, feature_id, is_leaf, leaf_class,
                left_child, right_child, threshold):
    return {
        "node_id": node_id, "feature_id": feature_id, "is_leaf": is_leaf,
        "leaf_class": leaf_class, "left_child": left_child,
        "right_child": right_child, "threshold": threshold,
    }


def _tier1_test_nodes():
    """Tier1 test tree (6 nodes). Node list and expected classes:

    - 0: feat2 mean_pkt_len <= 150? left=1 : right=5 (leaf2 UNCERTAIN).
      Visit 1. mean_pkt_len > 150 -> leaf2 on visit 2 (TLS/slowloris-pad
      like: large padded packets escalate to tier2).
    - 1: feat10 psh_cnt <= 1? left=2 : right=5 (leaf2). Visit 2.
      psh_cnt >= 2 with mean_pkt_len <= 150 -> leaf2 on visit 3
      (flood-like).
    - 2: feat11 ack_cnt <= 2? left=3 (leaf0 CLEAR) : right=4 (leaf1
      CLEAR_ATTACK). Visit 3; leaves reached on visit 4 (bound is 4).

    Visit-bound note (verified): the syn>=1 AND ack_cnt>=3 conjunction
    needs four internal ancestors (mean, psh, syn, ack), putting leaf1
    on visit 5 -- past the tier1 max-4-visits bound (exhaustion -> 2).
    The tree therefore checks ack_cnt>=3 at node 2 and every generated
    leaf1 template additionally carries syn_cnt>=1, so the conjunction
    holds for all generated leaf1 vectors; ack_cnt>=3 in turn implies
    an established flow. All leaves are within 4 visits under either
    counting (nodes visited, or edges descended).
    """
    return [
        _tier1_node(0, 2, 0, 0, 1, 5, 150),
        _tier1_node(1, 10, 0, 0, 2, 5, 1),
        _tier1_node(2, 11, 0, 0, 3, 4, 2),
        _tier1_node(3, 0, 1, 0, 0, 0, 0),
        _tier1_node(4, 0, 1, 1, 0, 0, 0),
        _tier1_node(5, 0, 1, 2, 0, 0, 0),
    ]


def _write_tier1_csv(path, nodes):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(TIER1_HEADER)
        for node in sorted(nodes, key=lambda n: n["node_id"]):
            writer.writerow([node["node_id"], node["feature_id"],
                             node["is_leaf"], node["leaf_class"],
                             node["left_child"], node["right_child"],
                             node["threshold"]])


def write_tier1_model(path, variant="test"):
    """Write the small tier1 test tree (see _tier1_test_nodes)."""
    if variant != "test":
        raise ValueError("write_tier1_model: unsupported variant %r "
                         "(only 'test' exists)" % (variant,))
    _write_tier1_csv(path, _tier1_test_nodes())
    return str(path)


def write_tier1_fastpass_model(path):
    """Single root leaf0 (CLEAR) for og-bench --mode fast_pass."""
    _write_tier1_csv(path, [_tier1_node(0, 0, 1, 0, 0, 0, 0)])
    return str(path)


def write_vanilla_model(path):
    """Phase1-format vanilla test model (tier1 header, leaves 0/1 only).

    Labelled a test model, not a trained one. Tree (leaves within 4
    visits, inside the Phase1 8-visit bound):
    0: mean_pkt_len<=150? 1 : leaf1; 1: psh_cnt<=1? 2 : leaf1;
    2: ack_cnt<=2? leaf0 : leaf1. Nodes 3=leaf0, 4=leaf1.
    """
    nodes = [
        _tier1_node(0, 2, 0, 0, 1, 4, 150),
        _tier1_node(1, 10, 0, 0, 2, 4, 1),
        _tier1_node(2, 11, 0, 0, 3, 4, 2),
        _tier1_node(3, 0, 1, 0, 0, 0, 0),
        _tier1_node(4, 0, 1, 1, 0, 0, 0),
    ]
    _write_tier1_csv(path, nodes)
    return str(path)


def _tier2_nodes_for_expert(expert_id):
    """Full balanced tree for one expert: 1023 nodes, 10 levels.

    Heap indexing on local node_id (root 0; children 2*i+1, 2*i+2).
    Levels 1..9 are internal (511 nodes); level 10 leaves (512 nodes)
    are reached on visit 10, within the max-10-visits bound (depth in
    edges = 9). The feature checked at each level cycles through the
    expert subset; the threshold is TIER2_THRESHOLDS[feature]. Leaf
    scores cycle [-80, -20, 20, 80] by leaf_index (0 = leftmost leaf);
    leaf_class = 1 iff score > 0. Leftmost leaf (all-left path) scores
    -80/class 0; rightmost leaf (all-right, index 511, 511 % 4 = 3)
    scores +80/class 1, for every expert.
    """
    subset = EXPERT_SUBSETS[expert_id]
    nodes = []
    for idx in range(TIER2_NODES_PER_EXPERT):
        level = (idx + 1).bit_length()  # root idx0 -> level 1
        if level >= TIER2_LEVELS:
            leaf_index = idx - (2 ** (TIER2_LEVELS - 1) - 1)
            score = TIER2_LEAF_SCORES[leaf_index % 4]
            nodes.append({
                "expert_id": expert_id, "node_id": idx, "feature_id": 0,
                "is_leaf": 1, "leaf_class": 1 if score > 0 else 0,
                "leaf_score": score, "left_child": 0, "right_child": 0,
                "threshold": 0,
            })
        else:
            feature_id = subset[(level - 1) % len(subset)]
            nodes.append({
                "expert_id": expert_id, "node_id": idx,
                "feature_id": feature_id, "is_leaf": 0, "leaf_class": 0,
                "leaf_score": 0, "left_child": 2 * idx + 1,
                "right_child": 2 * idx + 2,
                "threshold": TIER2_THRESHOLDS[feature_id],
            })
    return nodes


def write_tier2_models(path):
    """Write all 3 experts (3069 rows). Deterministic, well under 1 s."""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(TIER2_HEADER)
        for expert_id in sorted(EXPERT_SUBSETS.keys()):
            for node in _tier2_nodes_for_expert(expert_id):
                writer.writerow([node["expert_id"], node["node_id"],
                                 node["feature_id"], node["is_leaf"],
                                 node["leaf_class"], node["leaf_score"],
                                 node["left_child"], node["right_child"],
                                 node["threshold"]])
    return str(path)


def _to_int(value):
    text = str(value).strip()
    if text == "":
        raise ValueError("empty numeric field")
    try:
        return int(text)
    except ValueError:
        return int(float(text))


def load_tier1(path):
    """Load a tier1 CSV; returned list is indexed by node_id position."""
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    nodes = [{
        "node_id": _to_int(r["node_id"]),
        "feature_id": _to_int(r["feature_id"]),
        "is_leaf": _to_int(r["is_leaf"]),
        "leaf_class": _to_int(r["leaf_class"]),
        "left_child": _to_int(r["left_child"]),
        "right_child": _to_int(r["right_child"]),
        "threshold": _to_int(r["threshold"]),
    } for r in rows]
    nodes.sort(key=lambda n: n["node_id"])
    return nodes


def load_tier2(path):
    """Load a tier2 CSV as {expert_id: [nodes indexed by local node_id]}."""
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    by_expert = {}
    for r in rows:
        expert_id = _to_int(r["expert_id"])
        by_expert.setdefault(expert_id, []).append({
            "node_id": _to_int(r["node_id"]),
            "feature_id": _to_int(r["feature_id"]),
            "is_leaf": _to_int(r["is_leaf"]),
            "leaf_class": _to_int(r["leaf_class"]),
            "leaf_score": _to_int(r["leaf_score"]),
            "left_child": _to_int(r["left_child"]),
            "right_child": _to_int(r["right_child"]),
            "threshold": _to_int(r["threshold"]),
        })
    for expert_id in by_expert:
        by_expert[expert_id].sort(key=lambda n: n["node_id"])
    return by_expert


def _trunc_div10(total):
    """Trunc-toward-zero division by 10 (sign-correct, integer only)."""
    quotient = abs(total) // 10
    return quotient if total >= 0 else -quotient


def _mirror_tier1(tier1_nodes, features):
    idx = 0
    for _visit in range(4):  # max 4 node visits; exhaustion -> 2
        if idx < 0 or idx >= len(tier1_nodes):
            return 2
        node = tier1_nodes[idx]
        if node["is_leaf"]:
            # og_tier1_step (og_common.h): decision = leaf_class <= 2 ?
            # leaf_class : OG_LEAF_UNCERTAIN_ESCALATE (2). The C field is
            # __u8, so only >2 is reachable there; out-of-range negative
            # Python values likewise normalize to 2.
            leaf_class = node["leaf_class"]
            return leaf_class if 0 <= leaf_class <= 2 else 2
        fid = node["feature_id"]
        if fid < 0 or fid >= len(features):
            return 2
        if features[fid] <= node["threshold"]:
            idx = node["left_child"]
        else:
            idx = node["right_child"]
    return 2


def _mirror_tier2_expert(nodes, features):
    """Return (leaf_class, leaf_score); exhaustion -> (0, 0)."""
    if not nodes:
        return (0, 0)
    idx = 0
    for _visit in range(10):  # max 10 visits/expert; exhaustion -> 0/0
        if idx < 0 or idx >= len(nodes):
            return (0, 0)
        node = nodes[idx]
        if node["is_leaf"]:
            # og_tier2_step (og_common.h): decision = leaf_class ? 1 : 0
            # (any nonzero -> 1); score = og_clamp_score(leaf_score),
            # clamped to [-100, 100].
            cls = 1 if node["leaf_class"] else 0
            score = node["leaf_score"]
            if score > 100:
                score = 100
            elif score < -100:
                score = -100
            return (cls, score)
        fid = node["feature_id"]
        if fid < 0 or fid >= len(features):
            return (0, 0)
        if features[fid] <= node["threshold"]:
            idx = node["left_child"]
        else:
            idx = node["right_child"]
    return (0, 0)


def _mirror_one(tier1_nodes, tier2_by_expert, flow, sticky, threshold):
    features = [_to_int(flow[name]) for name in FEATURES]
    expert_id = _to_int(flow["expert_id"])
    tier1_class = _mirror_tier1(tier1_nodes, features)
    # Consensus always spans experts 0,1,2; a missing expert/tree
    # contributes the og_tier2_eval_array default (score 0, class 0).
    classes = []
    scores = []
    for expert in (0, 1, 2):
        cls, score = _mirror_tier2_expert(
            tier2_by_expert.get(expert), features)
        classes.append(cls)
        scores.append(score)
    total = 0
    for expert, score in zip((0, 1, 2), scores):
        total += (sticky if expert == expert_id else 10) * score
    weighted = _trunc_div10(total)
    tier2_class = 1 if weighted >= threshold else 0
    disagreement = 1 if len(set(classes)) > 1 else 0
    return (tier1_class, tier2_class, weighted, disagreement)


def python_mirror_eval(tier1_nodes, tier2_by_expert, flows,
                       sticky=20, threshold=0):
    """Exact Python mirror of c_og_eval consensus evaluation.

    ``flows`` is one flow dict (returns one tuple) or a list of flow
    dicts (returns a list of tuples); each tuple is
    (tier1_class, tier2_class, weighted_score, disagreement_flag).
    """
    if isinstance(flows, dict):
        return _mirror_one(tier1_nodes, tier2_by_expert, flows,
                           sticky, threshold)
    return [_mirror_one(tier1_nodes, tier2_by_expert, flow,
                        sticky, threshold) for flow in flows]


def _flow(**overrides):
    flow = {name: 0 for name in FEATURES}
    flow.update(overrides)
    return flow


_BIG = 999999999


def _archetypes():
    """Hand-built templates; expected classes derived in comments.

    Tier1 expectations use _tier1_test_nodes; tier2 expectations use
    the per-expert subsets/thresholds above (leftmost leaf -80/0,
    rightmost +80/1; leaf_index % 4 selects [-80,-20,20,80]).
    """
    return [
        # benign_clear: tier1 leaf0 (mean100, psh1, ack2); tier2 all-left
        # (-80/0 each) -> benign consensus.
        _flow(pkt_count=20, byte_count=8000, mean_pkt_len=100, syn_cnt=1,
              psh_cnt=1, ack_cnt=2),
        # clear_attack leaf1: syn1 AND ack5>=3 with mean100, psh1 ->
        # tier1 leaf1. Tier2 benign (ack is not a tier2 feature).
        _flow(pkt_count=30, byte_count=8000, mean_pkt_len=100, syn_cnt=1,
              psh_cnt=1, ack_cnt=5),
        # uncertain -> tier2 attack: every feature huge. Tier1 root
        # mean>150 -> leaf2. Tier2 all-right (+80/1 each) -> attack.
        _flow(**{name: _BIG for name in FEATURES}),
        # uncertain -> tier2 benign: mean600>150 -> leaf2. Tier2: expert
        # A bits 100010001 (leaf 273, score -20/0), B/C all-left -80/0.
        _flow(mean_pkt_len=600),
        # flood-like leaf2: mean120<=150, psh5>=2 -> leaf2 (visit 3).
        # Tier2 benign (psh5 equals tier2 thr 5 -> left; rest left).
        _flow(pkt_count=50, byte_count=6000, mean_pkt_len=120, syn_cnt=1,
              psh_cnt=5, ack_cnt=4),
        # disagreement A-attack: A subset huge (mean600>500, span/small/
        # bytes huge) -> A +80/1; B/C zero -> -80/0. Tier1 leaf2.
        _flow(mean_pkt_len=600, byte_count=_BIG, pkt_len_span=_BIG,
              small_pkt_cnt=_BIG),
        # disagreement B-attack: B subset huge -> B +80/1; A/C benign.
        # Tier1 leaf0 (mean100, psh1, ack1).
        _flow(pkt_count=_BIG, byte_count=8000, mean_pkt_len=100,
              duration_us=_BIG, mean_iat_us=_BIG, iat_span_us=_BIG,
              syn_cnt=1, psh_cnt=1, ack_cnt=1),
        # disagreement C-attack: C subset huge -> C +80/1; A/B benign.
        # Tier1 leaf2 (psh huge >= 2, mean100<=150).
        _flow(mean_pkt_len=100, byte_count=8000, syn_cnt=_BIG,
              psh_cnt=_BIG, srv_pkts=_BIG, srv_bytes=_BIG,
              asym_ratio_x100=_BIG),
        # boundary tier1: mean_pkt_len == 150 == threshold -> left at
        # root; psh1, ack2 -> tier1 leaf0. Tier2 benign consensus.
        _flow(pkt_count=20, byte_count=8000, mean_pkt_len=150, syn_cnt=1,
              psh_cnt=1, ack_cnt=2),
        # boundary tier2: iat_span_us == 100000 == B threshold -> left
        # at every B level checking it; tier2 benign consensus.
        _flow(pkt_count=10, mean_pkt_len=100, iat_span_us=100000,
              syn_cnt=1, psh_cnt=1, ack_cnt=1),
        # srv/asym nonzero: C bits 110010110 (leaf 406, +20/1) vs A/B
        # -80/0 -> disagreement. Tier1 leaf0.
        _flow(pkt_count=20, byte_count=8000, mean_pkt_len=100, syn_cnt=1,
              psh_cnt=1, ack_cnt=2, srv_pkts=100, srv_bytes=999999,
              asym_ratio_x100=999999),
        # small_pkt: mean40, psh3>=2 -> tier1 leaf2. A bits for
        # small_pkt_cnt=50>10 give leaf 68 (-80/0); tier2 benign.
        _flow(pkt_count=60, byte_count=2400, mean_pkt_len=40,
              min_pkt_len=10, max_pkt_len=80, syn_cnt=1, psh_cnt=3,
              ack_cnt=3, small_pkt_cnt=50),
        # mixed disagreement: A bits 101010101 (leaf 341, -20/0), B
        # huge (+80/1), C zero (-80/0). Tier1 leaf2 (mean600).
        _flow(mean_pkt_len=600, duration_us=_BIG, mean_iat_us=_BIG,
              pkt_count=_BIG, iat_span_us=_BIG, small_pkt_cnt=_BIG),
    ]


def build_synthetic_flows(n=500, seed=42):
    """Deterministic synthetic flows18 rows (list of dicts, FEATURES
    order + expert_id last). Archetypes cycle; expert_id is seeded
    random 0..2 per flow; only features 3/4/7/8 (unused by every model
    here: min/max pkt len, min/max iat) are jittered, so archetype
    tier1/tier2 classes are invariant under the jitter."""
    rng = random.Random(seed)
    archetypes = _archetypes()
    flows = []
    for i in range(n):
        base = dict(archetypes[i % len(archetypes)])
        expert_id = rng.randint(0, 2)
        base["min_pkt_len"] = rng.randint(0, 60)
        base["max_pkt_len"] = rng.randint(60, 1500)
        base["min_iat_us"] = rng.randint(0, 1000)
        base["max_iat_us"] = rng.randint(1000, 100000)
        flow = {name: int(base[name]) for name in FEATURES}
        flow["expert_id"] = expert_id
        flows.append(flow)
    return flows


def write_flows18(flows, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(FEATURES + ["expert_id"])
        for flow in flows:
            writer.writerow([int(flow[name]) for name in FEATURES]
                            + [int(flow["expert_id"])])
    return str(path)


def _find_obj(data_plane_dir, explicit_names, glob_pattern):
    for name in explicit_names:
        candidate = Path(data_plane_dir) / name
        if candidate.exists():
            return candidate
    matches = sorted(Path(data_plane_dir).glob(glob_pattern))
    return matches[0] if matches else None


def _empty_field_loader_test(workdir, tier1_csv, tier2_csv):
    """og-bench with an empty tier1 threshold field must be rejected."""
    repo = Path(__file__).resolve().parents[1]
    data_plane = repo / "data_plane"
    loader_bin = data_plane / "og_loader"
    tier1_obj = _find_obj(data_plane,
                          ["og_tier1.bpf.o", "tier1_xdp.bpf.o",
                           "og_xdp_tier1.bpf.o"], "*tier1*.bpf.o")
    tier2_obj = _find_obj(data_plane,
                          ["og_tier2.bpf.o", "tier2_xdp.bpf.o",
                           "og_xdp_tier2.bpf.o"], "*tier2*.bpf.o")
    if not loader_bin.exists() or tier1_obj is None or tier2_obj is None:
        return {"skipped": True,
                "reason": "og_loader/tier1_obj/tier2_obj not present"}
    malformed = Path(workdir) / "tier1_malformed_empty_threshold.csv"
    with open(tier1_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    rows[1][TIER1_HEADER.index("threshold")] = ""  # empty data field
    with open(malformed, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerows(rows)
    cmd = [str(loader_bin), "og-bench", str(tier1_obj), str(tier2_obj),
           "--tier1-model", str(malformed),
           "--tier2-model", str(tier2_csv),
           "--mode", "fast_pass", "--repeats", "1"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    return {
        "skipped": False,
        "empty_field_og_loader_rejected": proc.returncode != 0,
        "rc": proc.returncode,
        "stderr_tail": (proc.stderr or "")[-2000:],
        "stdout_tail": (proc.stdout or "")[-2000:],
    }


def build_parser():
    parser = argparse.ArgumentParser(
        description="Phase 2 dataplane parity: Python mirror vs c_og_eval")
    parser.add_argument("--workdir", default="/tmp/og_phase2_test",
                        help="output directory for models/flows/results")
    parser.add_argument("--c-bin", default=None,
                        help="path to data_plane/c_og_eval "
                             "(default: derived from this file's repo root)")
    parser.add_argument("--flows", type=int, default=500,
                        help="number of synthetic flows")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    repo = Path(__file__).resolve().parents[1]
    c_bin = Path(args.c_bin) if args.c_bin else (
        repo / "data_plane" / "c_og_eval")

    tier1_csv = workdir / "tier1_test.csv"
    tier2_csv = workdir / "tier2_test.csv"
    fastpass_csv = workdir / "tier1_fastpass.csv"
    vanilla_csv = workdir / "vanilla_test.csv"
    write_tier1_model(tier1_csv)
    write_tier2_models(tier2_csv)
    write_tier1_fastpass_model(fastpass_csv)
    write_vanilla_model(vanilla_csv)

    flows = build_synthetic_flows(n=args.flows, seed=42)
    flows_csv = workdir / "flows18.csv"
    write_flows18(flows, flows_csv)

    tier1_nodes = load_tier1(tier1_csv)
    tier2_by_expert = load_tier2(tier2_csv)
    mirror = python_mirror_eval(tier1_nodes, tier2_by_expert, flows)

    failed = False
    error = None
    c_rows = []
    c_rc = None
    c_stderr_tail = ""
    if not c_bin.exists():
        failed = True
        error = "c_og_eval not found: %s" % c_bin
    else:
        out_csv = workdir / "c_og_eval_out.csv"
        proc = subprocess.run(
            [str(c_bin), str(tier1_csv), str(tier2_csv), str(flows_csv),
             str(out_csv)],
            capture_output=True, text=True, timeout=300)
        c_rc = proc.returncode
        c_stderr_tail = (proc.stderr or "")[-2000:]
        if proc.returncode != 0:
            failed = True
            error = "c_og_eval failed rc=%d" % proc.returncode
        else:
            with open(out_csv, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    c_rows.append((_to_int(row["tier1_class"]),
                                   _to_int(row["tier2_class"]),
                                   _to_int(row["weighted_score"]),
                                   _to_int(row["disagreement_flag"])))

    if error is not None or c_rc != 0:
        mismatches = len(flows)
        compared = mirror
    else:
        mismatches = 0
        if len(c_rows) != len(mirror):
            mismatches += abs(len(c_rows) - len(mirror))
        for want, got in zip(mirror, c_rows):
            if tuple(want) != tuple(got):
                mismatches += 1
        compared = c_rows

    tier1_counts = {"0": 0, "1": 0, "2": 0}
    tier2_counts = {"0": 0, "1": 0}
    disagreement_count = 0
    for tier1_class, tier2_class, _weighted, disagreement in compared:
        tier1_counts[str(tier1_class)] = tier1_counts.get(
            str(tier1_class), 0) + 1
        tier2_counts[str(tier2_class)] = tier2_counts.get(
            str(tier2_class), 0) + 1
        disagreement_count += int(disagreement)

    empty_field = _empty_field_loader_test(workdir, tier1_csv, tier2_csv)
    if not empty_field.get("skipped") and not empty_field.get(
            "empty_field_og_loader_rejected"):
        failed = True

    coverage_ok = (
        tier1_counts.get("0", 0) > 0 and tier1_counts.get("1", 0) > 0
        and tier1_counts.get("2", 0) > 0 and disagreement_count > 0
        and tier2_counts.get("0", 0) > 0 and tier2_counts.get("1", 0) > 0)
    if mismatches > 0 or not coverage_ok:
        failed = True

    rows = len(flows)
    result = {
        "rows": rows,
        "mismatches": mismatches,
        "match_pct": (100.0 * (rows - mismatches) / rows) if rows else 100.0,
        "coverage": {
            "tier1_class_counts": tier1_counts,
            "tier2_class_counts": tier2_counts,
            "disagreement_count": disagreement_count,
        },
        "workdir": str(workdir),
        "models": {
            "tier1": str(tier1_csv),
            "tier2": str(tier2_csv),
            "tier1_fastpass": str(fastpass_csv),
            "vanilla": str(vanilla_csv),
        },
        "c_eval_rc": c_rc,
        "c_eval_stderr_tail": c_stderr_tail,
        "error": error,
        "empty_field_og_loader_test": empty_field,
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
