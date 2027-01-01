#!/usr/bin/env python3
"""Deterministic OrthoGuard-XDP v2 web-bundle exporter.

Reads the frozen C headers and receipt files under ``docs/receipts/v2`` and
emits the five web JSON artifacts consumed by the web UI:

* ``web/public/data/models_v2_bundle.json``
* ``web/public/data/receipts_summary.json``
* ``web/public/data/sample_flows.json``
* ``web/public/data/holdout_replay.json``
* ``web/tests/fixtures/parity_vectors_500.json``

All model scores stored in the sample/parity/holdout artifacts come from
the real
C reference evaluator (``tools/og_eval_v2/og_eval_v2.c``) plus a tiny C
probe generated in a temporary directory that calls the shared
``og_v2_hash_key`` / ``og_v2_weighted_expert_score`` helpers from
``data_plane/v2/og_maps_v2.h``.  Python mirrors of the tree walks and the
TinyMLP forward pass are used only to *search* for parity vectors with
desired properties (exact thresholds, rare Tier-1 leaves, boundary
values) and to obtain leaf indices / MLP traces; every Python mirror
result is verified against the C oracle output for the same rows inside
:func:`build_payloads` and any drift raises ``RuntimeError``.

The exporter is read-only with respect to the repository sources: the
only repository writes are the five output paths above (under the chosen
output root).  C oracle binaries are built in a ``tempfile`` directory
that is removed before returning.  Output JSON is formatted with
``json.dumps(..., indent=2, sort_keys=True)`` plus a trailing newline
and contains no timestamps, so regeneration is byte-identical.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

__all__ = [
    "build_all",
    "export_all",
    "build_payloads",
    "main",
    "DEFAULT_OUTPUTS",
]

SCHEMA_MODELS = "orthoguard-v2-web-models/1"
SCHEMA_RECEIPTS = "orthoguard-v2-web-receipts/1"
SCHEMA_SAMPLES = "orthoguard-v2-web-sample-flows/1"
SCHEMA_PARITY = "orthoguard-v2-web-parity-vectors/1"
SCHEMA_HOLDOUT = "orthoguard-v2-web-holdout-replay/1"
HOLDOUT_MAX_JSON_BYTES = 286720

ORACLE_TOOL = "tools/og_eval_v2/og_eval_v2.c"

#: (payload key, output path relative to the chosen output root)
DEFAULT_OUTPUTS = (
    ("models_v2_bundle", Path("web/public/data/models_v2_bundle.json")),
    ("receipts_summary", Path("web/public/data/receipts_summary.json")),
    ("sample_flows", Path("web/public/data/sample_flows.json")),
    ("parity_vectors_500", Path("web/tests/fixtures/parity_vectors_500.json")),
    ("holdout_replay", Path("web/public/data/holdout_replay.json")),
)

EXPORTED_HEADER = "common/og_models_v2_exported.h"
ABI_HEADER = "common/og_abi_v2.h"
FEATURES_HEADER = "common/og_features_v2.h"
ABI_HASH_HEADER = "common/og_abi_v2_hash.h"
MAPS_HEADER = "data_plane/v2/og_maps_v2.h"

MODEL_BLOB_NAMES = (
    "og_model_tier0_5",
    "og_model_tier1_eps05",
    "og_model_expert_0",
    "og_model_expert_1",
    "og_model_expert_2",
    "og_model_tiny_mlp_int8",
    "og_model_vanilla",
    "og_model_advtrain",
    "og_model_static_gbdt",
)

LEAF_CLASS_NAMES = {0: "ESCALATE", 1: "CLEAR_BENIGN", 2: "CLEAR_ATTACK"}

SALT_ZERO = 0x00000000
SALT_ROTATED = 0x3C6EF372
SAMPLE_SALTS = (SALT_ZERO, SALT_ROTATED)
PARITY_SALTS = (SALT_ZERO, SALT_ROTATED, 0x9E3779B9, 0xFFFFFFFF)
HOLDOUT_SALTS = (0x00000000, 0x3C6EF372, 0xDEADBEEF, 0xFFFFFFFF)

PARITY_SEED = 20261229
PARITY_COUNT = 500
THRESHOLD_NEAR_WINDOW = 25

VERIFIER_PROGRAM_NAMES = (
    "xdp_og_v2_entry",
    "xdp_og_v2_t05",
    "xdp_og_v2_tier1",
    "xdp_og_v2_gbdt",
    "xdp_og_v2_mlp",
    "tc_og_v2_egress",
)

RECEIPT_FILES = (
    "docs/receipts/v2/phase5/latency-10trial-stats.json",
    "docs/receipts/v2/phase5/t4-5trial-stats.json",
    "docs/receipts/v2/phase4c/live-redteam-metrics.json",
    "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt",
    "docs/receipts/v2/phase4c/phase2-errata-rescore.json",
    "docs/receipts/v2/phase4a2/phase2-errata-rescore.json",
    "docs/receipts/v2/phase4a2/phase2-full-run-eval.json",
)

# Descriptive (unit, role) metadata per feature index.  Names/enums are
# parsed from the ABI header; these annotations are exporter metadata.
FEATURE_META = {
    0: ("bytes", "window"),
    1: ("bytes", "window_derived"),
    2: ("bytes", "window"),
    3: ("bytes", "window"),
    4: ("bytes", "window_derived"),
    5: ("count", "window"),
    6: ("count", "window"),
    7: ("microseconds", "window"),
    8: ("microseconds", "window_derived"),
    9: ("microseconds", "window"),
    10: ("microseconds", "window"),
    11: ("microseconds", "window_derived"),
    12: ("microseconds", "handshake"),
    13: ("count", "window_flag"),
    14: ("count", "window_flag"),
    15: ("count", "server_window"),
    16: ("bytes", "server_window"),
    17: ("ratio_x100", "window_derived"),
    18: ("bytes", "early"),
    19: ("bytes", "early"),
    20: ("bytes", "early"),
    21: ("octets", "cleartext_tls"),
    22: ("count", "cleartext_tls"),
    23: ("octets", "cleartext_dns"),
    24: ("entropy_x100", "cleartext_dns"),
    25: ("count", "window_flag"),
    26: ("flows_per_second", "cross_flow"),
    27: ("count", "cross_flow"),
    28: ("bytes", "lifetime_cumulative"),
    29: ("ratio_x100", "lifetime_cumulative"),
}

INT32_MIN_GUARD = -2147483647
INT32_MAX = 2147483647

# Mirrors OG_V2_FEAT_PAD (common/og_abi_v2.h): the C tree walks reject
# feature indices >= 32 before indexing the (padded) feature vector.
_GBDT_FEATURE_PAD = 32


# ---------------------------------------------------------------------------
# Curated sample scenarios.
#
# Feature vectors are literal f0..f29 snapshots copied from real held-out
# modern-CIA flows (flow suffix, packet index and eval stage noted in the
# source_flow_uid / snapshot label).  They are embedded here so the
# exporter never needs the (gitignored) capture corpus at runtime.
# Endpoints are deterministic synthetic client/server pairs; client ports
# were chosen so the salted primary expert differs between the two sample
# salts for every scenario (verified at export time against the C probe).
# ---------------------------------------------------------------------------

def _snap(pkt_idx, eval_stage, features):
    return {
        "label": "pkt {}, stage {}".format(pkt_idx, eval_stage),
        "pkt_idx": pkt_idx,
        "eval_stage": eval_stage,
        "features": list(features),
    }


SAMPLE_SCENARIOS = (
    {
        "id": "benign_http_keepalive",
        "title": "Benign HTTP Keep-Alive",
        "category": "benign",
        "subtype": "modern_benign_keepalive_burst",
        "description": (
            "Benign long-lived HTTP keep-alive flow: repeated small "
            "requests on one TCP connection over time."
        ),
        "source_flow_uid": (
            "og_modern_cia:benign_keepalive_burst__heldout_eval.pcap:3"
        ),
        "client": ("192.168.1.10", 53410),
        "server": ("93.184.216.34", 80),
        "proto": 6,
        "snapshots": (
            _snap(3, 2, [140, 72, 66, 74, 8, 2, 2, 6, 6, 6, 6, 0, 4, 0, 1,
                         1, 0, 100, 0, 0, 0, 0, 0, 0, 0, 1, 3, 1, 0, 0]),
            _snap(38, 4, [2382, 129, 66, 132, 66, 4, 20, 4174, 347, 6, 859,
                          853, 4, 16, 19, 18, 1582, 105, 0, 0, 66, 0, 0, 0,
                          0, 17, 3, 1, 1054, 66]),
            _snap(70, 4, [528, 129, 132, 132, 0, 0, 4, 579, 200, 160, 234,
                          74, 4, 4, 4, 3, 339, 100, 0, 0, 66, 0, 0, 0, 0,
                          4, 3, 1, 2109, 62]),
        ),
    },
    {
        "id": "benign_cdn_dns",
        "title": "Benign CDN DNS",
        "category": "benign",
        "subtype": "modern_benign_dns_cdn_high_entropy",
        "description": (
            "Benign DNS lookups for CDN hostnames with comparatively "
            "high-entropy names, sent to a public resolver."
        ),
        "source_flow_uid": (
            "og_modern_cia:benign_dns_cdn_high_entropy"
            "__heldout_eval.pcap:1"
        ),
        "client": ("192.168.1.10", 53412),
        "server": ("8.8.8.8", 53),
        "proto": 17,
        "snapshots": (
            _snap(1, 1, [89, 89, 89, 89, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                         0, 0, 100, 47, 0, 0, 0, 0, 29, 430, 0, 1, 1, 47,
                         4700]),
            _snap(2, 2, [89, 89, 89, 89, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                         1, 63, 50, 47, 0, 0, 0, 0, 29, 430, 0, 303, 1, 47,
                         73]),
        ),
    },
    {
        "id": "dns_tunneling_attack",
        "title": "DNS Tunneling Attack",
        "category": "attack",
        "subtype": "modern_atk_dns_tunnel_exfil",
        "description": (
            "Attack DNS exfiltration: long high-entropy subdomains "
            "carrying encoded payloads to an attacker resolver."
        ),
        "source_flow_uid": (
            "og_modern_cia:atk_dns_tunnel_exfil__heldout_eval.pcap:1"
        ),
        "client": ("192.168.1.20", 53412),
        "server": ("8.8.8.8", 53),
        "proto": 17,
        "snapshots": (
            _snap(1, 1, [122, 122, 122, 122, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
                         0, 0, 0, 100, 80, 0, 0, 0, 0, 62, 448, 0, 1, 1,
                         80, 8000]),
            _snap(2, 2, [122, 122, 122, 122, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
                         0, 1, 96, 50, 80, 0, 0, 0, 0, 62, 448, 0, 414, 1,
                         80, 82]),
        ),
    },
    {
        "id": "fast_multi_port_scan",
        "title": "Fast Multi-Port Scan",
        "category": "attack",
        "subtype": "modern_atk_fast_portscan",
        "description": (
            "Attack port scan probing many destination ports in quick "
            "succession from one source."
        ),
        "source_flow_uid": (
            "og_modern_cia:atk_fast_portscan__heldout_eval.pcap:1"
        ),
        "client": ("192.168.1.30", 53414),
        "server": ("93.184.216.34", 8080),
        "proto": 6,
        "snapshots": (
            _snap(2, 2, [74, 74, 74, 74, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                         1, 0, 50, 0, 0, 0, 0, 0, 0, 0, 1, 407, 64, 0, 0]),
        ),
    },
    {
        "id": "high_rate_syn_udp_flood",
        "title": "High-Rate SYN/UDP Flood",
        "category": "attack",
        "subtype": "modern_atk_syn_ack_udp_flood",
        "description": (
            "Attack flood mixing high-rate SYN and UDP packets aimed "
            "at overwhelming the destination."
        ),
        "source_flow_uid": (
            "og_modern_cia:atk_syn_ack_udp_flood__heldout_eval.pcap:1"
        ),
        "client": ("192.168.1.40", 53414),
        "server": ("93.184.216.34", 8080),
        "proto": 6,
        "snapshots": (
            _snap(2, 2, [74, 74, 74, 74, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                         1, 0, 50, 0, 0, 0, 0, 0, 0, 0, 1, 448, 64, 0, 0]),
        ),
    },
    {
        "id": "sustained_bulk_exfiltration",
        "title": "Sustained Bulk Exfiltration",
        "category": "attack",
        "subtype": "modern_atk_bulk_tls_exfil",
        "description": (
            "Attack sustained exfiltration over TLS: large cumulative "
            "client-to-server payload on a long-lived flow."
        ),
        "source_flow_uid": (
            "og_modern_cia:atk_bulk_tls_exfil__heldout_eval.pcap:3"
        ),
        "client": ("192.168.1.50", 53416),
        "server": ("93.184.216.34", 443),
        "proto": 6,
        "snapshots": (
            _snap(3, 2, [140, 72, 66, 74, 8, 2, 2, 100, 100, 100, 100, 0,
                         96, 0, 1, 1, 0, 100, 0, 0, 0, 0, 0, 0, 0, 1, 3, 1,
                         0, 0]),
            _snap(38, 4, [281025, 11878, 66, 63778, 63712, 3, 23, 3255, 16,
                          1, 1867, 1866, 96, 20, 22, 15, 1900, 143, 0, 0,
                          517, 16, 8, 0, 0, 21, 3, 1, 279499, 14702]),
        ),
    },
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_text(path):
    return Path(path).read_text(encoding="utf-8")


def _load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _salt_hex(salt):
    return "0x{:08x}".format(salt & 0xFFFFFFFF)


def _salt_entries(salts):
    return [{"hex": _salt_hex(s), "u32": s} for s in salts]


def _parse_int_define(text, name):
    match = re.search(
        r"^#define\s+{}\s+(-?\d+)\s*$".format(re.escape(name)),
        text,
        re.MULTILINE,
    )
    if not match:
        raise ValueError("define {} not found".format(name))
    return int(match.group(1))


def _parse_array_ints(text, name):
    match = re.search(
        r"\b{}\[\d*\]\s*=\s*\{{(.*?)\}}\s*;".format(re.escape(name)),
        text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("array {} not found".format(name))
    body = match.group(1)
    return [int(tok) for tok in re.findall(r"-?\d+", body)]


def _parse_feature_names(text):
    start = text.index("OG_V2_FEATURE_NAMES")
    end = text.index("};", start)
    names = re.findall(r'"([^"]+)"', text[start:end])
    if len(names) != 30:
        raise ValueError(
            "expected 30 feature names, parsed {}".format(len(names)))
    return names


def _parse_feature_enums(text):
    start = text.index("enum og_v2_feature_id")
    end = text.index("};", start)
    enums = {}
    for name, idx in re.findall(
            r"(OG_F_[A-Z0-9_]+)\s*=\s*(\d+)", text[start:end]):
        enums[int(idx)] = name
    if len(enums) != 30:
        raise ValueError(
            "expected 30 feature enums, parsed {}".format(len(enums)))
    return enums


def _parse_tier05_indices(text):
    start = text.index("OG_V2_TIER05_INDICES")
    end = text.index("};", start)
    # Keep only the braced initializer body (the declarator ahead of it
    # carries the array-size macro).
    brace = text.index("{", start, end)
    indices = [int(tok) for tok in re.findall(r"\d+", text[brace:end])]
    if not indices:
        raise ValueError("Tier-0.5 indices not found")
    return indices


# ---------------------------------------------------------------------------
# OGM2 blob parsing (layout: common/og_model_v2_abi.h)
# ---------------------------------------------------------------------------

class _Reader(object):
    def __init__(self, data, context):
        self._data = data
        self._off = 0
        self._context = context

    def _take(self, fmt):
        size = struct.calcsize(fmt)
        if self._off + size > len(self._data):
            raise ValueError(
                "truncated blob while parsing {}".format(self._context))
        values = struct.unpack_from(fmt, self._data, self._off)
        self._off += size
        return values

    def u32(self):
        return self._take("<I")[0]

    def i32(self):
        return self._take("<i")[0]

    def i8(self):
        return self._take("<b")[0]

    def remaining(self):
        return len(self._data) - self._off


def _parse_gbdt_blob(name, data):
    reader = _Reader(data, name)
    magic = reader.u32()
    kind = reader.u32()
    n_trees = reader.u32()
    score_shift = reader.u32()
    if magic != 0x324D474F:
        raise ValueError("{}: bad OGM2 magic {:#x}".format(name, magic))
    if kind != 0:
        raise ValueError("{}: expected GBDT kind 0, got {}".format(name, kind))
    trees = []
    for tree_index in range(n_trees):
        n_nodes = reader.u32()
        if n_nodes == 0:
            raise ValueError(
                "{}: tree {} has no nodes (root 0 out of range)".format(
                    name, tree_index))
        nodes = []
        for node_index in range(n_nodes):
            node = {
                "feature": reader.i32(),
                "threshold": reader.i32(),
                "left": reader.i32(),
                "right": reader.i32(),
                "leaf_score": reader.i32(),
            }
            feature = node["feature"]
            if feature >= _GBDT_FEATURE_PAD:
                raise ValueError(
                    "{}: tree {} node {}: feature {} out of range "
                    "[0, {})".format(
                        name, tree_index, node_index, feature,
                        _GBDT_FEATURE_PAD))
            if feature >= 0:
                # Internal-node children must address this tree's nodes.
                # Leaf nodes (feature < 0) carry no children; shipped
                # leaves use left == right == -1.
                for child_field in ("left", "right"):
                    child = node[child_field]
                    if not 0 <= child < n_nodes:
                        raise ValueError(
                            "{}: tree {} node {}: {} child {} out of "
                            "range [0, {})".format(
                                name, tree_index, node_index, child_field,
                                child, n_nodes))
            nodes.append(node)
        trees.append({"root": 0, "n_nodes": n_nodes, "nodes": nodes})
    if reader.remaining() != 0:
        raise ValueError(
            "{}: {} trailing bytes after GBDT parse".format(
                name, reader.remaining()))
    return {
        "name": name,
        "kind_int": kind,
        "n_trees": n_trees,
        "score_shift": score_shift,
        "trees": trees,
    }


def _parse_mlp_blob(name, data):
    reader = _Reader(data, name)
    magic = reader.u32()
    kind = reader.u32()
    n_layers = reader.u32()
    score_shift = reader.u32()
    if magic != 0x324D474F:
        raise ValueError("{}: bad OGM2 magic {:#x}".format(name, magic))
    if kind != 1:
        raise ValueError("{}: expected MLP kind 1, got {}".format(name, kind))
    n_in = reader.u32()
    mean_q4 = [reader.i32() for _ in range(n_in)]
    inv_std_q8 = [reader.i32() for _ in range(n_in)]
    layers = []
    for _ in range(n_layers):
        in_dim = reader.u32()
        out_dim = reader.u32()
        shift = reader.i32()
        weights = []
        for _o in range(out_dim):
            weights.append([reader.i8() for _i in range(in_dim)])
        bias = [reader.i32() for _o in range(out_dim)]
        layers.append({
            "in_dim": in_dim,
            "out_dim": out_dim,
            "shift": shift,
            "weights": weights,
            "bias": bias,
        })
    if reader.remaining() != 0:
        raise ValueError(
            "{}: {} trailing bytes after MLP parse".format(
                name, reader.remaining()))
    return {
        "name": name,
        "kind_int": kind,
        "n_layers": n_layers,
        "n_in": n_in,
        "score_shift": score_shift,
        "mean_q4": mean_q4,
        "inv_std_q8": inv_std_q8,
        "layers": layers,
    }


def _parse_exported_header(text):
    blobs = {}
    for name in MODEL_BLOB_NAMES + ("og_model_tier1_eps0",):
        values = _parse_array_ints(text, name)
        for value in values:
            if not 0 <= value <= 255:
                raise ValueError(
                    "{}: byte value {} out of range".format(name, value))
        data = bytes(values)
        length_name = name + "_len"
        match = re.search(
            r"\b{}\s*=\s*(\d+)\s*;".format(re.escape(length_name)), text)
        if match and int(match.group(1)) != len(data):
            raise ValueError(
                "{}: declared length {} != parsed {}".format(
                    name, match.group(1), len(data)))
        blobs[name] = data
    leaf_class = _parse_array_ints(text, "og_exported_tier1_leaf_class")
    thresholds = {
        "tau_05": _parse_int_define(text, "OG_EXPORTED_TAU_05"),
        "tau_2_gbdt": _parse_int_define(text, "OG_EXPORTED_TAU_2_GBDT"),
        "tau_2_mlp": _parse_int_define(text, "OG_EXPORTED_TAU_2_MLP"),
    }
    defines = {
        "tier05_trees": _parse_int_define(text, "OG_EXPORTED_TIER05_TREES"),
        "tier1_trees": _parse_int_define(text, "OG_EXPORTED_TIER1_TREES"),
        "expert_trees": _parse_int_define(text, "OG_EXPORTED_EXPERT_TREES"),
        "mlp_layers": _parse_int_define(text, "OG_EXPORTED_MLP_LAYERS"),
    }
    return blobs, leaf_class, thresholds, defines


# ---------------------------------------------------------------------------
# Python mirrors (search / trace helpers; verified against the C oracle)
# ---------------------------------------------------------------------------

def _walk_tree(tree, features):
    """Return (leaf_index, leaf_score) for one parsed tree.

    The walk is bounded to len(nodes) + 1 steps, mirroring the fixed
    bound of the C tree walks: a cyclic or otherwise malformed tree
    raises instead of looping forever, and an out-of-range node or
    feature index raises ValueError before it is used for indexing.
    """
    nodes = tree["nodes"]
    if not nodes:
        raise ValueError("GBDT tree has no nodes (root out of range)")
    idx = tree.get("root", 0)
    max_steps = len(nodes) + 1
    for _step in range(max_steps):
        if (isinstance(idx, bool) or not isinstance(idx, int)
                or not 0 <= idx < len(nodes)):
            raise ValueError(
                "GBDT tree node index {!r} out of range [0, {})".format(
                    idx, len(nodes)))
        node = nodes[idx]
        feature = node["feature"]
        if feature < 0:
            return idx, node["leaf_score"]
        if feature >= _GBDT_FEATURE_PAD or feature >= len(features):
            raise ValueError(
                "GBDT tree node {}: feature {} out of range "
                "(feature_pad={}, n_features={})".format(
                    idx, feature, _GBDT_FEATURE_PAD, len(features)))
        idx = (node["left"] if features[feature] <= node["threshold"]
               else node["right"])
    raise RuntimeError(
        "GBDT tree walk exhausted {} steps (len(nodes)+1) without "
        "reaching a leaf; cyclic or malformed tree".format(max_steps))


def _eval_gbdt(parsed, features):
    total = 0
    for tree in parsed["trees"]:
        _idx, leaf_score = _walk_tree(tree, features)
        total += leaf_score
    return total


def _ilog2_q4(x_u32):
    x = x_u32 & 0xFFFFFFFF
    if x == 0:
        return 0
    b = 0
    y = x
    if y >= (1 << 16):
        b += 16
        y >>= 16
    if y >= (1 << 8):
        b += 8
        y >>= 8
    if y >= (1 << 4):
        b += 4
        y >>= 4
    if y >= (1 << 2):
        b += 2
        y >>= 2
    if y >= 2:
        b += 1
    y = ((x << (31 - b)) & 0xFFFFFFFF) >> 27
    return (b << 4) | (y & 0xF)


def _mlp_trace(parsed, features):
    """Return (quantized_input, hidden_activations, score)."""
    mean_q4 = parsed["mean_q4"]
    inv_std_q8 = parsed["inv_std_q8"]
    act = []
    for i in range(parsed["n_in"]):
        q = ((_ilog2_q4(features[i]) - mean_q4[i]) * inv_std_q8[i]) >> 8
        if q < -127:
            q = -127
        elif q > 127:
            q = 127
        act.append(q)
    quantized = list(act)
    hidden = []
    layers = parsed["layers"]
    for layer_index, layer in enumerate(layers):
        is_last = layer_index == len(layers) - 1
        nxt = []
        for o in range(layer["out_dim"]):
            acc = layer["bias"][o]
            row = layer["weights"][o]
            for i in range(layer["in_dim"]):
                acc += row[i] * act[i]
            acc >>= layer["shift"]
            if not is_last and acc < 0:
                acc = 0
            nxt.append(acc)
        act = nxt
        if not is_last:
            hidden.append(list(act))
    return quantized, hidden, act[0]


def _weighted_numerator(scores, primary, primary_weight, other_weight):
    total = 0
    for expert, score in enumerate(scores):
        weight = primary_weight if expert == primary else other_weight
        total += weight * score
    return total


def _weighted_score_floor(numerator, divisor):
    if numerator < 0:
        return -((abs(numerator) + divisor - 1) // divisor)
    return numerator // divisor


def _hash_key_python(key_bytes, salt):
    """Python mirror of og_v2_hash_key (search helper; C-verified later)."""
    if len(key_bytes) != 44:
        raise ValueError("flow key must be 44 bytes")
    h = (2166136261 ^ (salt & 0xFFFFFFFF)) & 0xFFFFFFFF
    for byte in key_bytes:
        h ^= byte
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x7FEB352D) & 0xFFFFFFFF
    h ^= h >> 15
    return h & 0xFFFFFFFF


def _expert_order(primary, n_experts):
    return [primary] + [e for e in range(n_experts) if e != primary]


# ---------------------------------------------------------------------------
# Canonical flow keys
# ---------------------------------------------------------------------------

def _ipv4_words(dotted):
    parts = dotted.split(".")
    if len(parts) != 4:
        raise ValueError("bad IPv4 address {!r}".format(dotted))
    octets = [int(p) for p in parts]
    word = ((octets[0] << 24) | (octets[1] << 16) |
            (octets[2] << 8) | octets[3])
    return [word, 0, 0, 0]


def _endpoint(dotted, port):
    return {"ip": _ipv4_words(dotted), "port": int(port)}


def _ep_sort_key(endpoint):
    return (tuple(endpoint["ip"]), endpoint["port"])


def _canonical_endpoints(ep_x, ep_y):
    if _ep_sort_key(ep_x) <= _ep_sort_key(ep_y):
        return ep_x, ep_y
    return ep_y, ep_x


def _flow_key_bytes(ep_a, ep_b, proto):
    out = bytearray()
    for endpoint in (ep_a, ep_b):
        for word in endpoint["ip"]:
            out += struct.pack("<I", word & 0xFFFFFFFF)
        out += struct.pack("<H", endpoint["port"] & 0xFFFF)
        out += struct.pack("<H", 0)
    out.append(proto & 0xFF)
    out.append(4)
    out += struct.pack("<H", 0)
    data = bytes(out)
    if len(data) != 44:
        raise RuntimeError("internal error: flow key is {} bytes".format(
            len(data)))
    return data


def _flow_key_object(ep_a, ep_b, proto):
    return {
        "endpoint_a": {"ip": list(ep_a["ip"]), "port": ep_a["port"]},
        "endpoint_b": {"ip": list(ep_b["ip"]), "port": ep_b["port"]},
        "proto": proto,
        "af": 4,
    }


def _random_flow_key_bytes(rng):
    ep_x = {"ip": [rng.getrandbits(32), 0, 0, 0],
            "port": rng.randint(1, 65535)}
    ep_y = {"ip": [rng.getrandbits(32), 0, 0, 0],
            "port": rng.randint(1, 65535)}
    ep_a, ep_b = _canonical_endpoints(ep_x, ep_y)
    proto = rng.choice((6, 17))
    return _flow_key_bytes(ep_a, ep_b, proto)


# ---------------------------------------------------------------------------
# JSON conversion of parsed models
# ---------------------------------------------------------------------------

def _trees_to_json(parsed):
    trees = []
    for tree_index, tree in enumerate(parsed["trees"]):
        trees.append({
            "tree_index": tree_index,
            "root": tree["root"],
            "n_nodes": tree["n_nodes"],
            "nodes": [
                {
                    "feature": node["feature"],
                    "threshold": node["threshold"],
                    "left": node["left"],
                    "right": node["right"],
                    "leaf_score": node["leaf_score"],
                }
                for node in tree["nodes"]
            ],
        })
    return trees


def _gbdt_to_json(parsed):
    return {
        "name": parsed["name"],
        "n_trees": parsed["n_trees"],
        "score_shift": parsed["score_shift"],
        "trees": _trees_to_json(parsed),
    }


def _mlp_to_json(parsed):
    layers = []
    n_layers = len(parsed["layers"])
    for layer_index, layer in enumerate(parsed["layers"]):
        layers.append({
            "layer_index": layer_index,
            "in_dim": layer["in_dim"],
            "out_dim": layer["out_dim"],
            "shift": layer["shift"],
            "relu": layer_index != n_layers - 1,
            "weights": [list(row) for row in layer["weights"]],
            "bias": list(layer["bias"]),
        })
    return {
        "name": parsed["name"],
        "kind": "mlp",
        "n_layers": parsed["n_layers"],
        "n_in": parsed["n_in"],
        "score_shift": parsed["score_shift"],
        "mean_q4": list(parsed["mean_q4"]),
        "inv_std_q8": list(parsed["inv_std_q8"]),
        "layers": layers,
    }


# ---------------------------------------------------------------------------
# Receipts summary
# ---------------------------------------------------------------------------

def _parse_verifier_receipt(text):
    found = []
    for match in re.finditer(
            r"program\[(\d+)\]:\s*verified insns=(\d+)", text):
        found.append((int(match.group(1)), int(match.group(2))))
    found.sort()
    if len(found) != len(VERIFIER_PROGRAM_NAMES):
        raise ValueError(
            "verifier receipt: expected {} program lines, parsed {}".format(
                len(VERIFIER_PROGRAM_NAMES), len(found)))
    programs = []
    for position, (index, insns) in enumerate(found):
        if index != position:
            raise ValueError(
                "verifier receipt: unexpected program index {}".format(index))
        programs.append({
            "index": index,
            "name": VERIFIER_PROGRAM_NAMES[position],
            "verified_insns": insns,
        })
    return {
        "source": RECEIPT_FILES[3],
        "programs": programs,
        "total_verified_insns": sum(p["verified_insns"] for p in programs),
    }


def _build_receipts_summary(repo_root, thresholds):
    provenance = []
    payloads = {}
    for rel in RECEIPT_FILES:
        path = repo_root / rel
        provenance.append({"path": rel, "sha256": _sha256_file(path)})
        payloads[rel] = path

    latency = _load_json(payloads[RECEIPT_FILES[0]])
    t4 = _load_json(payloads[RECEIPT_FILES[1]])
    live = _load_json(payloads[RECEIPT_FILES[2]])
    verifier_text = _read_text(payloads[RECEIPT_FILES[3]])
    rescore_4c = _load_json(payloads[RECEIPT_FILES[4]])
    # RECEIPT_FILES[5] (phase4a2 rescore) is read for its provenance hash
    # above; no fields are copied from it into the summary.
    full_4a2 = _load_json(payloads[RECEIPT_FILES[6]])

    lat_env = latency.get("environment", {})
    lat_method = latency.get("method", {})
    lat_checks = latency.get("checks", {})
    trials = lat_method.get("trials", lat_checks.get("n_trials_requested"))
    repeat = lat_method.get("repeat", lat_checks.get("repeat"))
    scope_latency = {
        "platform": lat_env.get("platform"),
        "kernel": lat_env.get("release"),
        "release": lat_env.get("release"),
        "system": lat_env.get("system"),
        "machine": lat_env.get("machine"),
        "python": lat_env.get("python"),
        "uname": lat_env.get("uname"),
        "honesty": lat_env.get("honesty", lat_method.get("honesty")),
        "harness_sha256": lat_env.get("harness_sha256"),
        "xdp_obj_sha256": lat_env.get("xdp_sha256"),
        "tc_obj_sha256": lat_env.get("tc_sha256"),
        "units": lat_method.get("units"),
        "trials": trials,
        "repeat": repeat,
    }

    live_env = live.get("environment", {})
    t4_env = t4.get("environment", {})
    scope_netns = {
        "platform": live_env.get("platform"),
        "kernel": live_env.get("release"),
        "release": live_env.get("release"),
        "system": t4_env.get("system"),
        "machine": t4_env.get("machine"),
        "python": live_env.get("python"),
        "honesty": live_env.get("honesty", t4_env.get("honesty")),
        "source": RECEIPT_FILES[2],
        "t4_source": RECEIPT_FILES[1],
    }

    stat_keys = ("min", "median", "mean", "p95", "iqr", "max",
                 "n", "p25", "p75")
    latency_stats = {}
    for path_name, stats in latency.get("stats", {}).items():
        latency_stats[path_name] = {
            key: stats[key] for key in stat_keys if key in stats}

    t4_stats_src = t4.get("stats", {})
    t4_stats = {}
    for key in ("bidir", "rx_only", "measured_difference"):
        if key in t4_stats_src:
            t4_stats[key] = copy.deepcopy(t4_stats_src[key])

    live_block = {}
    for key in ("r1", "r2", "r3", "r4", "r5", "r6", "r7", "t4",
                "tier1_clear_attack_views", "tier1_leaf_class_provenance",
                "shipped_thresholds"):
        if key in live:
            live_block[key] = copy.deepcopy(live[key])

    lodo_src = full_4a2["pillar2_public_lodo"]
    folds_src = lodo_src["folds"]
    lodo = {
        "n_folds": lodo_src["n_folds"],
        "macro_roc_auc_teacher": lodo_src["macro_roc_auc_teacher"],
        "macro_roc_auc_tier0_5": lodo_src["macro_roc_auc_tier0_5"],
        "macro_pr_auc_teacher": lodo_src["macro_pr_auc_teacher"],
        "macro_recall_at_operating_point_teacher": (
            lodo_src["macro_recall_at_operating_point_teacher"]),
        "folds": [copy.deepcopy(folds_src[name])
                  for name in sorted(folds_src)],
    }

    table4 = rescore_4c["table4_flow_cascade_and_operating_curve"]
    cascade_headline = copy.deepcopy(table4["headline_cascade"])

    # Recorded Gate-2 evaluation (Phase 4A2 / R7) — kept separate from the
    # final R1 rescore headline above (Phase 4C), which is NOT a Gate-2 verdict.
    gate2_source = full_4a2["quality_gates"]["gates"]["gate2_cascade_recall"]
    gate2_record = copy.deepcopy(gate2_source)
    gate2_record["gap"] = round(
        gate2_record["target"] - gate2_record["recall"], 6)
    gate2_record["source"] = RECEIPT_FILES[6]

    return {
        "schema": SCHEMA_RECEIPTS,
        "provenance": provenance,
        "thresholds": {
            "tau_05": thresholds["tau_05"],
            "tau_2_gbdt": thresholds["tau_2_gbdt"],
            "tau_2_mlp": thresholds["tau_2_mlp"],
            "source": EXPORTED_HEADER,
        },
        "scope": {
            "latency": scope_latency,
            "netns_redteam": scope_netns,
        },
        "verifier": _parse_verifier_receipt(verifier_text),
        "latency_10trial": {
            "command": latency.get("command"),
            "method": copy.deepcopy(latency.get("method")),
            "stats": latency_stats,
        },
        "t4_5trial": {
            "checks": copy.deepcopy(t4.get("checks")),
            "method": copy.deepcopy(t4.get("method")),
            "stats": t4_stats,
        },
        "live_redteam": live_block,
        "lodo": lodo,
        "modern_scorecard": copy.deepcopy(
            rescore_4c["table6_modern_scorecard"]),
        "eot_salt_aware": copy.deepcopy(
            rescore_4c["table7_eot_salt_aware"]),
        "cascade_headline": cascade_headline,
        "cascade_headline_source": RECEIPT_FILES[4],
        "quality_gates": {
            "source": RECEIPT_FILES[6],
            "gates": {
                "gate2_cascade_recall": gate2_record,
            },
        },
    }


# ---------------------------------------------------------------------------
# Parity vector search (Python mirrors only; C-verified in build_payloads)
# ---------------------------------------------------------------------------

_PLAUSIBLE_RANGES = (
    (0, 8000), (0, 1600), (0, 300), (0, 1600), (0, 1600), (0, 32),
    (0, 32), (0, 120000), (0, 8000), (0, 2000), (0, 12000), (0, 12000),
    (0, 20000), (0, 32), (0, 32), (0, 32), (0, 120000), (0, 2000),
    (0, 1600), (0, 1600), (0, 1600), (0, 255), (0, 255), (0, 255),
    (0, 600), (0, 32), (1, 600), (1, 64), (0, 400000), (0, 200000),
)


def _plausible_features(rng):
    features = [rng.randint(lo, hi) for lo, hi in _PLAUSIBLE_RANGES]
    if rng.random() < 0.25:
        features[0] = rng.randint(0, 400000)
    if rng.random() < 0.25:
        features[28] = rng.randint(0, 900000)
    if rng.random() < 0.20:
        features[7] = rng.randint(0, 5000000)
    if rng.random() < 0.20:
        features[16] = rng.randint(0, 900000)
    if rng.random() < 0.15:
        features[17] = rng.randint(0, 100000)
    if rng.random() < 0.15:
        features[29] = rng.randint(0, 1000000)
    return features


def _small_features(rng):
    features = [rng.randint(0, 150) for _ in range(30)]
    features[0] = rng.randint(0, 300)
    features[7] = rng.randint(0, 5000)
    features[16] = rng.randint(0, 1000)
    features[24] = rng.randint(0, 600)
    features[26] = rng.randint(1, 600)
    features[27] = rng.randint(1, 64)
    features[28] = rng.randint(0, 600)
    features[29] = rng.randint(0, 2000)
    return features


def _wide_features(rng):
    return [rng.randint(-4096, 16384) for _ in range(30)]


def _boundary_features(rng, thresholds_by_feature):
    features = _plausible_features(rng)
    specials = (0, 1, -1, 2, -2, INT32_MAX, INT32_MIN_GUARD, 65535,
                65536, 1000000, -1000000)
    for idx in rng.sample(range(30), 8):
        pool = list(specials)
        for thr in thresholds_by_feature.get(idx, ()):
            pool.extend((thr - 1, thr, thr + 1))
        features[idx] = rng.choice(pool)
    return features


def _mutated_features(rng, bases):
    base = list(rng.choice(bases))
    for _ in range(rng.randint(1, 8)):
        idx = rng.randrange(30)
        if rng.random() < 0.15:
            base[idx] = 0
        else:
            base[idx] = base[idx] + rng.randint(-200, 2000)
    return base


def _tier05_candidate(rng, tier05_thresholds):
    features = _plausible_features(rng)
    for idx in range(18, 28):
        pool = [0, 1]
        for thr in tier05_thresholds.get(idx, ()):
            pool.extend((thr - 1, thr, thr + 1))
        if rng.random() < 0.75:
            features[idx] = rng.choice(pool)
        else:
            lo, hi = _PLAUSIBLE_RANGES[idx]
            features[idx] = rng.randint(lo, hi)
    return features


def _thresholds_by_feature(parsed_models):
    by_feature = {}
    for parsed in parsed_models:
        for tree in parsed["trees"]:
            for node in tree["nodes"]:
                feature = node["feature"]
                if feature >= 0:
                    by_feature.setdefault(feature, set()).add(
                        node["threshold"])
    return {idx: sorted(values) for idx, values in by_feature.items()}


def _generate_parity_candidates(models, thresholds, leaf_class,
                                attack_bases):
    """Search deterministically for the 500 parity feature vectors.

    Returns ``(candidates, stats)`` where each candidate is a dict with
    ``category``, ``features`` and ``flow_key_bytes``.  Scores used while
    searching come from the Python mirrors; the caller re-scores every
    candidate with the C oracle and raises on any drift.
    """
    rng = random.Random(PARITY_SEED)
    candidates = []
    seen = set()
    stats = {}

    tier05_model = models["og_model_tier0_5"]
    tier1_model = models["og_model_tier1_eps05"]
    expert_models = [models["og_model_expert_{}".format(i)] for i in range(3)]
    mlp_model = models["og_model_tiny_mlp_int8"]
    tier1_tree = tier1_model["trees"][0]

    weight_primary = models["_meta"]["expert_primary_weight"]
    weight_other = models["_meta"]["expert_other_weight"]
    divisor = models["_meta"]["expert_weight_divisor"]
    n_experts = models["_meta"]["max_experts"]

    all_thresholds = _thresholds_by_feature(
        [tier05_model, tier1_model] + expert_models)
    tier05_thresholds = _thresholds_by_feature([tier05_model])

    def tier05_score(features):
        return _eval_gbdt(tier05_model, features)

    def expert_scores(features):
        return [_eval_gbdt(model, features) for model in expert_models]

    def mlp_score(features):
        return _mlp_trace(mlp_model, features)[2]

    def tier1_info(features):
        leaf_index, score = _walk_tree(tier1_tree, features)
        if 0 <= leaf_index < len(leaf_class):
            leaf_cls = leaf_class[leaf_index]
        else:
            leaf_cls = 0
        return leaf_index, score, leaf_cls

    def weighted_for(features, flow_key_bytes, salt):
        scores = expert_scores(features)
        primary = _hash_key_python(flow_key_bytes, salt) % n_experts
        numerator = _weighted_numerator(
            scores, primary, weight_primary, weight_other)
        return _weighted_score_floor(numerator, divisor), scores, primary

    def add(category, features, flow_key_bytes=None):
        features = list(features)
        key = tuple(features)
        if key in seen:
            return False
        seen.add(key)
        if flow_key_bytes is None:
            flow_key_bytes = _random_flow_key_bytes(rng)
        candidates.append({
            "category": category,
            "features": features,
            "flow_key_bytes": flow_key_bytes,
        })
        return True

    def mixed_features(attack_fraction=0.35):
        roll = rng.random()
        if roll < attack_fraction and attack_bases:
            return _mutated_features(rng, attack_bases)
        if roll < attack_fraction + 0.30:
            return _plausible_features(rng)
        if roll < attack_fraction + 0.50:
            return _wide_features(rng)
        return _small_features(rng)

    near_window = THRESHOLD_NEAR_WINDOW

    # -- exact Tier-0.5 threshold (plus a near-threshold companion) --
    exact = None
    near = None
    attempts = 0
    for attempts in range(1, 400001):
        feats = _tier05_candidate(rng, tier05_thresholds)
        score = tier05_score(feats)
        if (near is None and score != thresholds["tau_05"]
                and abs(score - thresholds["tau_05"]) <= near_window):
            near = list(feats)
        if score == thresholds["tau_05"]:
            exact = list(feats)
            if near is not None:
                break
    stats["tier05_threshold_attempts"] = attempts
    if exact is None:
        raise RuntimeError(
            "parity search: no Tier-0.5 exact-threshold vector in "
            "{} attempts".format(attempts))
    if near is None:
        raise RuntimeError(
            "parity search: no Tier-0.5 near-threshold vector in "
            "{} attempts".format(attempts))
    add("threshold_tier05_exact", exact)
    add("threshold_tier05_near", near)

    # -- exact GBDT-MTD weighted threshold (salt 0x00000000) --
    exact = None
    exact_flow = None
    near = None
    near_flow = None
    attempts = 0
    for attempts in range(1, 200001):
        feats = mixed_features(attack_fraction=0.45)
        flow = _random_flow_key_bytes(rng)
        score, _scores, _primary = weighted_for(feats, flow, SALT_ZERO)
        if (near is None and score != thresholds["tau_2_gbdt"]
                and abs(score - thresholds["tau_2_gbdt"]) <= near_window):
            near = list(feats)
            near_flow = flow
        if score == thresholds["tau_2_gbdt"]:
            exact = list(feats)
            exact_flow = flow
            if near is not None:
                break
    stats["gbdt_threshold_attempts"] = attempts
    if exact is None:
        raise RuntimeError(
            "parity search: no GBDT exact-threshold vector in "
            "{} attempts".format(attempts))
    if near is None:
        raise RuntimeError(
            "parity search: no GBDT near-threshold vector in "
            "{} attempts".format(attempts))
    add("threshold_gbdt_exact", exact, exact_flow)
    add("threshold_gbdt_near", near, near_flow)

    # -- exact TinyMLP threshold --
    exact = None
    near = None
    attempts = 0
    for attempts in range(1, 200001):
        feats = mixed_features(attack_fraction=0.25)
        score = mlp_score(feats)
        if (near is None and score != thresholds["tau_2_mlp"]
                and abs(score - thresholds["tau_2_mlp"]) <= near_window):
            near = list(feats)
        if score == thresholds["tau_2_mlp"]:
            exact = list(feats)
            if near is not None:
                break
    stats["mlp_threshold_attempts"] = attempts
    if exact is None:
        raise RuntimeError(
            "parity search: no TinyMLP exact-threshold vector in "
            "{} attempts".format(attempts))
    if near is None:
        raise RuntimeError(
            "parity search: no TinyMLP near-threshold vector in "
            "{} attempts".format(attempts))
    add("threshold_mlp_exact", exact)
    add("threshold_mlp_near", near)

    # -- Tier-1 leaf classes --
    def search_category(category, predicate, maker, max_attempts, stat_name):
        for attempt in range(1, max_attempts + 1):
            feats, flow = maker()
            if tuple(feats) in seen:
                continue
            if predicate(feats, flow):
                stats[stat_name] = attempt
                if not add(category, feats, flow):
                    continue
                return True
        raise RuntimeError(
            "parity search: category {} exhausted {} attempts".format(
                category, max_attempts))

    def plausible_or_small():
        if rng.random() < 0.5:
            return _plausible_features(rng), None
        return _small_features(rng), None

    search_category(
        "tier1_clear_benign",
        lambda f, _flow: tier1_info(f)[2] == 1
        and tier05_score(f) <= thresholds["tau_05"],
        plausible_or_small, 400000, "tier1_clear_benign_attempts")
    search_category(
        "tier1_clear_attack",
        lambda f, _flow: tier1_info(f)[2] == 2,
        plausible_or_small, 400000, "tier1_clear_attack_attempts")
    search_category(
        "tier1_clear_attack",
        lambda f, _flow: tier1_info(f)[2] == 2,
        plausible_or_small, 400000, "tier1_clear_attack_2_attempts")
    search_category(
        "tier1_escalate",
        lambda f, _flow: tier1_info(f)[2] == 0,
        plausible_or_small, 10000, "tier1_escalate_attempts")

    # -- Tier-2 cascade outcomes (salt 0x00000000) --
    def gbdt_maker():
        feats = mixed_features(attack_fraction=0.55)
        return feats, _random_flow_key_bytes(rng)

    def gbdt_drop_predicate(f, flow):
        if tier1_info(f)[2] != 0:
            return False
        if tier05_score(f) > thresholds["tau_05"]:
            return False
        score, _s, _p = weighted_for(f, flow, SALT_ZERO)
        return score > thresholds["tau_2_gbdt"]

    def mlp_drop_predicate(f, _flow):
        if tier1_info(f)[2] != 0:
            return False
        if tier05_score(f) > thresholds["tau_05"]:
            return False
        return mlp_score(f) > thresholds["tau_2_mlp"]

    def tier2_pass_predicate(f, flow):
        if tier1_info(f)[2] != 0:
            return False
        if tier05_score(f) > thresholds["tau_05"]:
            return False
        score, _s, _p = weighted_for(f, flow, SALT_ZERO)
        return (score <= thresholds["tau_2_gbdt"]
                and mlp_score(f) <= thresholds["tau_2_mlp"])

    def simple_maker():
        return mixed_features(attack_fraction=0.30), None

    search_category("cascade_tier2_gbdt_drop", gbdt_drop_predicate,
                    gbdt_maker, 200000, "tier2_gbdt_drop_attempts")
    search_category("cascade_tier2_gbdt_drop", gbdt_drop_predicate,
                    gbdt_maker, 200000, "tier2_gbdt_drop_2_attempts")
    search_category("cascade_tier2_mlp_drop", mlp_drop_predicate,
                    simple_maker, 200000, "tier2_mlp_drop_attempts")
    search_category("cascade_tier2_mlp_drop", mlp_drop_predicate,
                    simple_maker, 200000, "tier2_mlp_drop_2_attempts")
    search_category("cascade_tier2_pass", tier2_pass_predicate,
                    gbdt_maker, 200000, "tier2_pass_attempts")
    search_category("cascade_tier2_pass", tier2_pass_predicate,
                    gbdt_maker, 200000, "tier2_pass_2_attempts")

    # -- boundary / extreme / negative / zero specials --
    add("zero", [0] * 30)

    for special_index in range(4):
        feats = _plausible_features(rng)
        if special_index == 0:
            feats[0] = INT32_MAX
            feats[1] = INT32_MIN_GUARD
        for idx in rng.sample(range(30), 6):
            feats[idx] = rng.choice(
                (INT32_MAX, INT32_MIN_GUARD, INT32_MAX - 1,
                 INT32_MIN_GUARD + 1))
        add("extreme_int32", feats)

    for _ in range(4):
        feats = []
        for _i in range(30):
            if rng.random() < 0.7:
                feats.append(rng.randint(-100000, -1))
            else:
                feats.append(rng.randint(INT32_MIN_GUARD, -100001))
        add("negative_values", feats)

    for _ in range(6):
        add("boundary_values",
            _boundary_features(rng, all_thresholds))

    # -- deterministic fill to exactly PARITY_COUNT vectors --
    fill_styles = ("random_plausible", "random_small", "random_wide",
                   "random_boundary")
    fill_counter = 0
    while len(candidates) < PARITY_COUNT:
        style = fill_styles[fill_counter % len(fill_styles)]
        fill_counter += 1
        if style == "random_plausible":
            feats = _plausible_features(rng)
        elif style == "random_small":
            feats = _small_features(rng)
        elif style == "random_wide":
            feats = _wide_features(rng)
        else:
            feats = _boundary_features(rng, all_thresholds)
        if tuple(feats) in seen:
            continue
        add(style, feats)

    stats["total_candidates"] = len(candidates)
    return candidates, stats


# ---------------------------------------------------------------------------
# C oracle: og_eval_v2 batch evaluation + MTD probe
# ---------------------------------------------------------------------------

_PROBE_SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "og_maps_v2.h"

/* Reads lines: "<88-hex flow key> <salt_u32> <s0> <s1> <s2>".
 * Writes lines: "<hash_u32> <primary> <weighted_score> <numerator>".
 * All math is the shared C implementation from og_maps_v2.h. */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int main(void)
{
    char line[1024];
    _Static_assert(sizeof(struct og_v2_flow_key) == 44,
                   "flow key must be 44 bytes");

    while (fgets(line, sizeof(line), stdin)) {
        char hex[256];
        unsigned long salt_ul;
        long s0, s1, s2;
        unsigned char raw[44];
        struct og_v2_flow_key key;
        og_u32 hash;
        og_u32 primary;
        og_s32 weighted;
        long numerator;
        long weights[OG_V2_MAX_EXPERTS];
        unsigned int i;

        if (sscanf(line, "%255s %lu %ld %ld %ld",
                   hex, &salt_ul, &s0, &s1, &s2) != 5)
            return 2;
        if (strlen(hex) != 88)
            return 2;
        for (i = 0; i < 44; i++) {
            int hi = hex_nibble(hex[2 * i]);
            int lo = hex_nibble(hex[2 * i + 1]);

            if (hi < 0 || lo < 0)
                return 2;
            raw[i] = (unsigned char)((hi << 4) | lo);
        }
        (void)memcpy(&key, raw, sizeof(key));
        hash = og_v2_hash_key(&key, (og_u32)salt_ul);
        primary = hash % OG_V2_MAX_EXPERTS;
        weighted = og_v2_weighted_expert_score(
            (og_s32)s0, (og_s32)s1, (og_s32)s2, primary);
        for (i = 0; i < OG_V2_MAX_EXPERTS; i++)
            weights[i] = (i == primary)
                             ? (long)OG_V2_EXPERT_PRIMARY_WEIGHT
                             : (long)OG_V2_EXPERT_OTHER_WEIGHT;
        numerator = weights[0] * s0 + weights[1] * s1 + weights[2] * s2;
        printf("%u %u %d %ld\n", hash, primary, (int)weighted, numerator);
        (void)fflush(stdout);
    }
    return 0;
}
"""


def _find_compiler():
    compiler = shutil.which("gcc") or shutil.which("cc")
    if compiler is None:
        raise RuntimeError(
            "gcc/cc unavailable: the web exporter needs a C compiler to "
            "build the og_eval_v2 oracle and the MTD probe in a temp "
            "directory (for example: apt install gcc)")
    return compiler


def _run_oracle_command(cmd, input_text=None):
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(
            "failed to run oracle command {!r}: {}".format(cmd[0], exc))
    if proc.returncode != 0:
        raise RuntimeError(
            "oracle command failed (rc={}): {}\nstderr:\n{}".format(
                proc.returncode, " ".join(cmd), proc.stderr.strip()))
    return proc.stdout


def _exe_name(base):
    if sys.platform.startswith("win"):
        return base + ".exe"
    return base


def _build_oracle(repo_root, blobs, temp_dir):
    compiler = _find_compiler()
    common_dir = str(repo_root / "common")
    maps_dir = str(repo_root / "data_plane" / "v2")
    eval_exe = temp_dir / _exe_name("og_eval_v2")
    eval_src = repo_root / "tools" / "og_eval_v2" / "og_eval_v2.c"
    _run_oracle_command([
        compiler, "-O3", "-std=c11", "-I" + common_dir,
        str(eval_src), "-o", str(eval_exe),
    ])

    probe_src = temp_dir / "og_mtd_probe.c"
    probe_src.write_text(_PROBE_SOURCE, encoding="utf-8")
    probe_exe = temp_dir / _exe_name("og_mtd_probe")
    _run_oracle_command([
        compiler, "-O3", "-std=c11", "-I" + common_dir, "-I" + maps_dir,
        str(probe_src), "-o", str(probe_exe),
    ])

    model_bins = {}
    for name in MODEL_BLOB_NAMES:
        bin_path = temp_dir / (name + ".bin")
        bin_path.write_bytes(blobs[name])
        model_bins[name] = bin_path

    build_label = "{} -O3 -std=c11 -I common tools/og_eval_v2/og_eval_v2.c -o og_eval_v2".format(
        Path(compiler).name)
    return {
        "compiler": compiler,
        "eval_exe": eval_exe,
        "probe_exe": probe_exe,
        "model_bins": model_bins,
        "build_label": build_label,
    }


def _eval_rows_c(oracle, model_name, rows):
    """Run og_eval_v2 once for ``rows``; return {row_id: score}."""
    fields_count = 43
    lines = [",".join("c{}".format(i) for i in range(fields_count))]
    for row in rows:
        fields = ["0"] * fields_count
        fields[2] = row["row_id"]
        fields[11] = str(row["stage"])
        for i, value in enumerate(row["features"]):
            fields[13 + i] = str(value)
        lines.append(",".join(fields))
    csv_text = "\n".join(lines) + "\n"
    stdout = _run_oracle_command(
        [str(oracle["eval_exe"]), str(oracle["model_bins"][model_name])],
        input_text=csv_text)
    scores = {}
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(",")
        if len(parts) != 3:
            raise RuntimeError(
                "og_eval_v2({}): malformed output line {!r}".format(
                    model_name, line))
        row_id = parts[0]
        try:
            stage = int(parts[1])
            score = int(parts[2])
        except ValueError:
            raise RuntimeError(
                "og_eval_v2({}): non-integer output {!r}".format(
                    model_name, line))
        scores[row_id] = (stage, score)
    if len(scores) != len(rows):
        raise RuntimeError(
            "og_eval_v2({}): expected {} scores, got {}".format(
                model_name, len(rows), len(scores)))
    result = {}
    for row in rows:
        if row["row_id"] not in scores:
            raise RuntimeError(
                "og_eval_v2({}): missing row {}".format(
                    model_name, row["row_id"]))
        stage, score = scores[row["row_id"]]
        if stage != row["stage"]:
            raise RuntimeError(
                "og_eval_v2({}): row {} stage {} != expected {}".format(
                    model_name, row["row_id"], stage, row["stage"]))
        result[row["row_id"]] = score
    return result


def _probe_queries_c(oracle, queries):
    """Run the MTD probe once; return list of result dicts in order."""
    lines = []
    for query in queries:
        s0, s1, s2 = query["expert_scores"]
        lines.append("{} {} {} {} {}".format(
            query["flow_key_hex"], query["salt"], s0, s1, s2))
    stdout = _run_oracle_command(
        [str(oracle["probe_exe"])],
        input_text=("\n".join(lines) + "\n") if lines else "")
    results = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 4:
            raise RuntimeError("MTD probe: malformed output {!r}".format(line))
        try:
            hash_u32, primary, weighted, numerator = (
                int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]))
        except ValueError:
            raise RuntimeError(
                "MTD probe: non-integer output {!r}".format(line))
        results.append({
            "flow_hash_u32": hash_u32,
            "primary_expert": primary,
            "score": weighted,
            "weighted_numerator": numerator,
        })
    if len(results) != len(queries):
        raise RuntimeError(
            "MTD probe: expected {} results, got {}".format(
                len(queries), len(results)))
    return results


# ---------------------------------------------------------------------------
# Cascade assembly (all inputs are C-oracle scores)
# ---------------------------------------------------------------------------

def _cascade_for_salt(tier05_score_value, leaf_cls, gbdt_score_value,
                      mlp_score_value, thresholds):
    if tier05_score_value > thresholds["tau_05"]:
        return {
            "gbdt": {"verdict": "XDP_DROP", "terminal_stage": "tier05"},
            "mlp": {"verdict": "XDP_DROP", "terminal_stage": "tier05"},
        }
    if leaf_cls == 2:
        return {
            "gbdt": {"verdict": "XDP_DROP", "terminal_stage": "tier1"},
            "mlp": {"verdict": "XDP_DROP", "terminal_stage": "tier1"},
        }
    if leaf_cls == 1:
        return {
            "gbdt": {"verdict": "XDP_PASS", "terminal_stage": "tier1"},
            "mlp": {"verdict": "XDP_PASS", "terminal_stage": "tier1"},
        }
    gbdt_verdict = ("XDP_DROP" if gbdt_score_value > thresholds["tau_2_gbdt"]
                    else "XDP_PASS")
    mlp_verdict = ("XDP_DROP" if mlp_score_value > thresholds["tau_2_mlp"]
                   else "XDP_PASS")
    return {
        "gbdt": {"verdict": gbdt_verdict, "terminal_stage": "tier2_gbdt"},
        "mlp": {"verdict": mlp_verdict, "terminal_stage": "tier2_mlp"},
    }


def _gbdt_mtd_entry(probe_result, expert_scores, primary_weight,
                    other_weight, divisor, thresholds):
    primary = probe_result["primary_expert"]
    entry = {
        "flow_hash_u32": probe_result["flow_hash_u32"],
        "primary_expert": primary,
        "expert_order": _expert_order(primary, len(expert_scores)),
        "expert_scores": list(expert_scores),
        "weighted_numerator": probe_result["weighted_numerator"],
        "score": probe_result["score"],
        "verdict": ("DROP" if probe_result["score"] > thresholds["tau_2_gbdt"]
                    else "PASS"),
    }
    # Internal consistency: the C numerator/score must match the weights
    # parsed from the maps header.
    expected_num = _weighted_numerator(
        expert_scores, primary, primary_weight, other_weight)
    if expected_num != entry["weighted_numerator"]:
        raise RuntimeError(
            "weighted numerator drift: C {} != python {}".format(
                entry["weighted_numerator"], expected_num))
    expected_score = _weighted_score_floor(expected_num, divisor)
    if expected_score != entry["score"]:
        raise RuntimeError(
            "weighted score drift: C {} != python {}".format(
                entry["score"], expected_score))
    return entry


# ---------------------------------------------------------------------------
# Payload assembly
# ---------------------------------------------------------------------------

KERNEL_REACHED_KEYS = ("tier05", "tier1", "tier2_gbdt", "tier2_mlp")


def _kernel_snapshot_meta(snap):
    """Live-kernel dispatch metadata derived strictly from og_xdp_v2.bpf.c:317-345."""
    features = snap["features"]
    pkt_idx = snap["pkt_idx"]
    eval_stage = snap["eval_stage"]
    has_cleartext_meta = any(features[i] != 0 for i in (21, 22, 23))
    if pkt_idx == 1 and has_cleartext_meta:
        dispatch = "early_pkt1"
    elif pkt_idx == 3:
        dispatch = "early_pkt3"
    elif pkt_idx == 6:
        dispatch = "window_first"
    elif pkt_idx > 6 and (pkt_idx - 6) % 32 == 0:
        dispatch = "window_periodic"
    else:
        dispatch = "none_unevaluated"
    return {
        "kernel_dispatch_stage": dispatch,
        "is_live_kernel_eval_point": dispatch != "none_unevaluated",
        "offline_short_flow_flush": pkt_idx == 2 and eval_stage == 2,
    }


def _kernel_live_replay(snap_records, thresholds):
    """Stateful chronological kernel replay for all sample salts/slots.

    Mirrors og_xdp_v2.bpf.c cache and stage gating with the C-oracle tier
    scores already computed for each snapshot.  Returns, per snapshot index,
    ``{salt_hex: {slot: entry}}``.
    """
    live = [dict() for _ in snap_records]
    tau05 = thresholds["tau_05"]
    tau_gbdt = thresholds["tau_2_gbdt"]
    tau_mlp = thresholds["tau_2_mlp"]
    for salt in SAMPLE_SALTS:
        salt_hex = _salt_hex(salt)
        for slot in ("gbdt", "mlp"):
            state = "NONE"
            for snap_index, rec in enumerate(snap_records):
                snap = rec["snap"]
                meta = rec["meta"]
                pkt_idx = snap["pkt_idx"]
                dispatch = meta["kernel_dispatch_stage"]
                is_periodic = pkt_idx > 6 and (pkt_idx - 6) % 32 == 0
                prior = state
                reached = {key: False for key in KERNEL_REACHED_KEYS}
                stages = []
                tier05_score = rec["tier05_score"]
                tier1 = rec["tier1"]
                mlp_score = rec["mlp_score"]
                mlp_verdict = rec["mlp_verdict"]
                gbdt_entry = rec["gbdt_by_salt"][salt_hex]
                primary = gbdt_entry["primary_expert"]
                flow_hash = gbdt_entry["flow_hash_u32"]

                if prior == "BLOCK":
                    verdict = "XDP_DROP"
                    terminal = "entry_cached_drop"
                    state = "BLOCK"
                elif prior == "CLEAR_BENIGN" and not is_periodic:
                    verdict = "XDP_PASS"
                    terminal = "entry_cached_pass"
                    state = "CLEAR_BENIGN"
                elif dispatch == "none_unevaluated":
                    verdict = "XDP_PASS"
                    terminal = "entry_unevaluated_pass"
                elif dispatch in ("early_pkt1", "early_pkt3"):
                    reached["tier05"] = True
                    stages.append("tier05")
                    if tier05_score > tau05:
                        verdict = "XDP_DROP"
                        terminal = "tier05"
                        state = "BLOCK"
                    else:
                        verdict = "XDP_PASS"
                        terminal = "tier05"
                else:
                    reached["tier1"] = True
                    stages.append("tier1")
                    leaf_class = tier1["leaf_class"]
                    if leaf_class == 2:
                        verdict = "XDP_DROP"
                        terminal = "tier1"
                        state = "BLOCK"
                    elif leaf_class == 1:
                        verdict = "XDP_PASS"
                        terminal = "tier1"
                        state = "CLEAR_BENIGN"
                    else:
                        terminal = "tier2_gbdt" if slot == "gbdt" else "tier2_mlp"
                        reached[terminal] = True
                        stages.append(terminal)
                        if slot == "gbdt":
                            tier2_score = gbdt_entry["score"]
                            tier2_verdict = gbdt_entry["verdict"]
                        else:
                            tier2_score = mlp_score
                            tier2_verdict = mlp_verdict
                        if tier2_verdict == "DROP":
                            verdict = "XDP_DROP"
                            state = "BLOCK"
                        else:
                            verdict = "XDP_PASS"
                if terminal not in ("tier2_gbdt", "tier2_mlp"):
                    tier2_score = None
                    tier2_verdict = None
                if terminal != "tier05" and not reached["tier05"]:
                    t05_verdict = None
                    t05_score_out = None
                else:
                    t05_score_out = tier05_score
                    t05_verdict = ("DROP" if tier05_score > tau05
                                   else "PASS_TO_NEXT")
                if reached["tier1"]:
                    t1_class = tier1["leaf_class"]
                    t1_verdict = {0: "ESCALATE", 1: "PASS", 2: "DROP"}[t1_class]
                    t1_score_out = tier1["score"]
                else:
                    t1_class = None
                    t1_verdict = None
                    t1_score_out = None
                live[snap_index].setdefault(salt_hex, {})[slot] = {
                    "verdict": verdict,
                    "terminal_stage": terminal,
                    "stages_executed": stages,
                    "reached": reached,
                    "flow_verdict_before": prior,
                    "flow_verdict_after": state,
                    "dispatch_stage": dispatch,
                    "pkt_idx": pkt_idx,
                    "is_live_kernel_eval_point": meta["is_live_kernel_eval_point"],
                    "offline_short_flow_flush": meta["offline_short_flow_flush"],
                    "primary_expert": primary,
                    "flow_hash_u32": flow_hash,
                    "tier05_score": t05_score_out,
                    "tier05_verdict": t05_verdict,
                    "tier1_leaf_class": t1_class,
                    "tier1_verdict": t1_verdict,
                    "tier1_score": t1_score_out,
                    "tier2_score": tier2_score,
                    "tier2_verdict": tier2_verdict,
                }
    return live


def _extract_attack_bases():
    """Attack snapshot feature vectors used as parity-search seeds."""
    wanted = {
        "dns_tunneling_attack": 1,
        "fast_multi_port_scan": 0,
        "high_rate_syn_udp_flood": 0,
        "sustained_bulk_exfiltration": 1,
    }
    bases = []
    for scenario in SAMPLE_SCENARIOS:
        if scenario["id"] in wanted:
            snap = scenario["snapshots"][wanted[scenario["id"]]]
            bases.append(list(snap["features"]))
    return bases


def _load_holdout_seed_module(repo_root):
    """Load the self-contained held-out seed module from ``repo_root``."""
    seed_path = Path(repo_root) / "scripts" / "v2_holdout_seed.py"
    spec = importlib.util.spec_from_file_location(
        "v2_holdout_seed", seed_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(
            "could not load held-out seed module {}".format(seed_path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_payloads(repo_root):
    """Build the five payload dicts for ``repo_root`` (no repo writes)."""
    repo_root = Path(repo_root)

    exported_text = _read_text(repo_root / EXPORTED_HEADER)
    abi_text = _read_text(repo_root / ABI_HEADER)
    features_text = _read_text(repo_root / FEATURES_HEADER)
    abi_hash_text = _read_text(repo_root / ABI_HASH_HEADER)
    maps_text = _read_text(repo_root / MAPS_HEADER)
    oracle_tool_path = repo_root / ORACLE_TOOL

    blobs, leaf_class, thresholds, header_defines = _parse_exported_header(
        exported_text)
    feature_names = _parse_feature_names(abi_text)
    feature_enums = _parse_feature_enums(abi_text)
    tier05_indices = _parse_tier05_indices(abi_text)

    abi_sha_match = re.search(
        r'OG_ABI_V2_SHA256\s+"([0-9a-fA-F]+)"', abi_hash_text)
    if not abi_sha_match:
        raise ValueError("OG_ABI_V2_SHA256 not found in {}".format(
            ABI_HASH_HEADER))
    abi_sha256_declared = abi_sha_match.group(1).lower()

    expert_primary_weight = _parse_int_define(
        maps_text, "OG_V2_EXPERT_PRIMARY_WEIGHT")
    expert_other_weight = _parse_int_define(
        maps_text, "OG_V2_EXPERT_OTHER_WEIGHT")
    expert_divisor = _parse_int_define(
        maps_text, "OG_V2_EXPERT_WEIGHT_DIV")
    max_experts = _parse_int_define(maps_text, "OG_V2_MAX_EXPERTS")
    mtd_weights = ([expert_primary_weight]
                   + [expert_other_weight] * (max_experts - 1))

    models = {}
    for name, data in blobs.items():
        if name == "og_model_tiny_mlp_int8":
            models[name] = _parse_mlp_blob(name, data)
        else:
            models[name] = _parse_gbdt_blob(name, data)
    models["_meta"] = {
        "expert_primary_weight": expert_primary_weight,
        "expert_other_weight": expert_other_weight,
        "expert_weight_divisor": expert_divisor,
        "max_experts": max_experts,
    }

    score_shifts = set()
    for name, parsed in models.items():
        if name == "_meta":
            continue
        score_shifts.add(parsed["score_shift"])
    if len(score_shifts) != 1:
        raise ValueError(
            "model score_shifts disagree: {}".format(sorted(score_shifts)))
    score_shift = next(iter(score_shifts))

    tier0_5 = models["og_model_tier0_5"]
    tier1 = models["og_model_tier1_eps05"]
    tier1_alt = models["og_model_tier1_eps0"]
    mlp_model = models["og_model_tiny_mlp_int8"]
    experts = [models["og_model_expert_{}".format(i)]
               for i in range(max_experts)]
    if header_defines["tier05_trees"] != tier0_5["n_trees"]:
        raise ValueError("Tier-0.5 tree count disagrees with header define")
    if header_defines["tier1_trees"] != tier1["n_trees"]:
        raise ValueError("Tier-1 tree count disagrees with header define")
    for expert in experts:
        if header_defines["expert_trees"] != expert["n_trees"]:
            raise ValueError("expert tree count disagrees with header define")
    if header_defines["mlp_layers"] != mlp_model["n_layers"]:
        raise ValueError("MLP layer count disagrees with header define")

    features_json = []
    for index in range(30):
        unit, role = FEATURE_META[index]
        features_json.append({
            "index": index,
            "key": "f{}".format(index),
            "name": feature_names[index],
            "enum": feature_enums[index],
            "unit": unit,
            "role": role,
        })

    models_bundle = {
        "schema": SCHEMA_MODELS,
        "source": {
            "exported_header": EXPORTED_HEADER,
            "exported_header_sha256": _sha256_file(
                repo_root / EXPORTED_HEADER),
            "abi_header": ABI_HEADER,
            "abi_header_sha256": _sha256_file(repo_root / ABI_HEADER),
            "features_header": FEATURES_HEADER,
            "features_header_sha256": _sha256_file(
                repo_root / FEATURES_HEADER),
            "abi_hash_header": ABI_HASH_HEADER,
            "abi_hash_header_sha256": _sha256_file(
                repo_root / ABI_HASH_HEADER),
            "abi_sha256": abi_sha256_declared,
        },
        "features": features_json,
        "tier05_indices": tier05_indices,
        "thresholds": dict(thresholds),
        "model_architecture": {
            "score_shift": score_shift,
            "tier05_trees": tier0_5["n_trees"],
            "tier1_trees": tier1["n_trees"],
            "mtd_experts": max_experts,
            "mtd_trees_per_expert": experts[0]["n_trees"],
            "mtd_weights": list(mtd_weights),
            "mtd_divisor": expert_divisor,
            "mlp_layers": mlp_model["n_layers"],
            "tier1_leaf_class_len": len(leaf_class),
        },
        "tier0_5": _gbdt_to_json(tier0_5),
        "tier1": dict(
            _gbdt_to_json(tier1),
            leaf_class=list(leaf_class),
            leaf_class_names={
                str(code): name for code, name in LEAF_CLASS_NAMES.items()
            },
        ),
        "gbdt_mtd": {
            "n_experts": max_experts,
            "n_trees_per_expert": experts[0]["n_trees"],
            "weights": list(mtd_weights),
            "divisor": expert_divisor,
            "experts": [
                {
                    "expert_index": expert_index,
                    "name": expert["name"],
                    "score_shift": expert["score_shift"],
                    "trees": _trees_to_json(expert),
                }
                for expert_index, expert in enumerate(experts)
            ],
        },
        "tiny_mlp_int8": _mlp_to_json(mlp_model),
        "t4_ablation": {
            "vanilla": _gbdt_to_json(models["og_model_vanilla"]),
            "advtrain": _gbdt_to_json(models["og_model_advtrain"]),
            "static_gbdt": _gbdt_to_json(models["og_model_static_gbdt"]),
        },
        "tier1_alt_eps0": _gbdt_to_json(tier1_alt),
    }

    receipts_summary = _build_receipts_summary(repo_root, thresholds)

    # ---- sample flow keys (canonical) ----
    sample_infos = []
    for scenario in SAMPLE_SCENARIOS:
        ep_client = _endpoint(*scenario["client"])
        ep_server = _endpoint(*scenario["server"])
        ep_a, ep_b = _canonical_endpoints(ep_client, ep_server)
        key_bytes = _flow_key_bytes(ep_a, ep_b, scenario["proto"])
        sample_infos.append({
            "scenario": scenario,
            "ep_a": ep_a,
            "ep_b": ep_b,
            "key_bytes": key_bytes,
            "key_hex": key_bytes.hex(),
        })

    attack_bases = _extract_attack_bases()
    parity_candidates, _search_stats = _generate_parity_candidates(
        models, thresholds, leaf_class, attack_bases)
    if len(parity_candidates) != PARITY_COUNT:
        raise RuntimeError(
            "parity search produced {} candidates, expected {}".format(
                len(parity_candidates), PARITY_COUNT))

    # ---- held-out replay seed (self-contained sibling module) ----
    holdout_seed = _load_holdout_seed_module(repo_root)
    if tuple(getattr(holdout_seed, "HOLDOUT_SALTS", ())) != HOLDOUT_SALTS:
        raise RuntimeError("held-out seed salts drift from exporter salts")
    holdout_provenance_seed = getattr(
        holdout_seed, "HOLDOUT_PROVENANCE", None)
    if not isinstance(holdout_provenance_seed, dict) \
            or not holdout_provenance_seed:
        raise RuntimeError("held-out seed provenance missing or empty")
    holdout_rows_seed = getattr(holdout_seed, "HOLDOUT_ROWS", None)
    if holdout_rows_seed is None:
        raise RuntimeError("held-out seed rows missing")
    _holdout_required = (
        "id", "family", "family_id", "subtype", "ground_truth",
        "pkt_idx", "eval_stage", "proto", "dispatch_stage", "features",
        "flow_key_hex", "source_file", "source_flow_uid",
        "source_row_index", "overlap_with_sample_scenarios",
    )
    holdout_rows_sorted = []
    _seen_holdout_ids = set()
    for _seed_row in holdout_rows_seed:
        if not isinstance(_seed_row, dict):
            raise RuntimeError("held-out seed row is not an object")
        _missing = [k for k in _holdout_required if k not in _seed_row]
        if _missing:
            raise RuntimeError(
                "held-out seed row {} missing fields {}".format(
                    _seed_row.get("id"), _missing))
        if _seed_row["id"] in _seen_holdout_ids:
            raise RuntimeError(
                "held-out seed duplicate id {}".format(_seed_row["id"]))
        _seen_holdout_ids.add(_seed_row["id"])
        _feats = _seed_row["features"]
        if not isinstance(_feats, (list, tuple)) or len(_feats) != 30 \
                or any(isinstance(v, bool) or not isinstance(v, int)
                       or v < 0 or v > INT32_MAX for v in _feats):
            raise RuntimeError(
                "held-out seed row {} features are not 30 ints in "
                "[0, INT32_MAX]".format(_seed_row["id"]))
        if not isinstance(_seed_row["ground_truth"], int) \
                or isinstance(_seed_row["ground_truth"], bool) \
                or _seed_row["ground_truth"] not in (0, 1):
            raise RuntimeError(
                "held-out seed row {} bad ground_truth".format(
                    _seed_row["id"]))
        if not isinstance(_seed_row["pkt_idx"], int) \
                or isinstance(_seed_row["pkt_idx"], bool) \
                or _seed_row["pkt_idx"] < 1:
            raise RuntimeError(
                "held-out seed row {} bad pkt_idx".format(
                    _seed_row["id"]))
        if not isinstance(_seed_row["eval_stage"], int) \
                or isinstance(_seed_row["eval_stage"], bool) \
                or not 1 <= _seed_row["eval_stage"] <= 4:
            raise RuntimeError(
                "held-out seed row {} bad eval_stage".format(
                    _seed_row["id"]))
        if not isinstance(_seed_row["proto"], int) \
                or isinstance(_seed_row["proto"], bool) \
                or _seed_row["proto"] not in (6, 17):
            raise RuntimeError(
                "held-out seed row {} bad proto".format(
                    _seed_row["id"]))
        if not isinstance(_seed_row["source_row_index"], int) \
                or isinstance(_seed_row["source_row_index"], bool) \
                or _seed_row["source_row_index"] < 0:
            raise RuntimeError(
                "held-out seed row {} bad source_row_index".format(
                    _seed_row["id"]))
        if not isinstance(_seed_row["overlap_with_sample_scenarios"], bool):
            raise RuntimeError(
                "held-out seed row {} bad "
                "overlap_with_sample_scenarios".format(_seed_row["id"]))
        try:
            _key_bytes = bytes.fromhex(_seed_row["flow_key_hex"])
        except (TypeError, ValueError):
            raise RuntimeError(
                "held-out seed row {} bad flow_key_hex".format(
                    _seed_row["id"]))
        if len(_key_bytes) != 44:
            raise RuntimeError(
                "held-out seed row {} flow_key_hex is not 44 bytes".format(
                    _seed_row["id"]))
        holdout_rows_sorted.append(_seed_row)
    holdout_rows_sorted.sort(key=lambda r: r["id"])
    if len(holdout_rows_sorted) != 240:
        raise RuntimeError(
            "held-out seed row count {} != 240".format(
                len(holdout_rows_sorted)))

    # ---- collect oracle rows ----
    rows = []
    for info in sample_infos:
        scenario = info["scenario"]
        for snap_index, snap in enumerate(scenario["snapshots"]):
            row_id = "sample:{}:{}".format(scenario["id"], snap_index)
            rows.append({
                "row_id": row_id,
                "stage": snap["eval_stage"],
                "features": list(snap["features"]),
            })
    for vec_index, candidate in enumerate(parity_candidates):
        rows.append({
            "row_id": "v{:04d}".format(vec_index),
            "stage": 0,
            "features": list(candidate["features"]),
        })
    for seed_row in holdout_rows_sorted:
        rows.append({
            "row_id": "holdout:{}".format(seed_row["id"]),
            "stage": seed_row["eval_stage"],
            "features": list(seed_row["features"]),
        })

    c_model_map = {
        "tier05": "og_model_tier0_5",
        "tier1": "og_model_tier1_eps05",
        "expert_0": "og_model_expert_0",
        "expert_1": "og_model_expert_1",
        "expert_2": "og_model_expert_2",
        "tiny_mlp_int8": "og_model_tiny_mlp_int8",
        "vanilla": "og_model_vanilla",
        "advtrain": "og_model_advtrain",
        "static_gbdt": "og_model_static_gbdt",
    }
    python_score_fns = {
        "tier05": lambda f: _eval_gbdt(tier0_5, f),
        "tier1": lambda f: _eval_gbdt(tier1, f),
        "expert_0": lambda f: _eval_gbdt(experts[0], f),
        "expert_1": lambda f: _eval_gbdt(experts[1], f),
        "expert_2": lambda f: _eval_gbdt(experts[2], f),
        "tiny_mlp_int8": lambda f: _mlp_trace(mlp_model, f)[2],
        "vanilla": lambda f: _eval_gbdt(models["og_model_vanilla"], f),
        "advtrain": lambda f: _eval_gbdt(models["og_model_advtrain"], f),
        "static_gbdt": lambda f: _eval_gbdt(
            models["og_model_static_gbdt"], f),
    }

    oracle_meta = {
        "tool": ORACLE_TOOL,
        "sha256": _sha256_file(oracle_tool_path),
        "build": None,  # filled from the actual compiler below
    }

    with tempfile.TemporaryDirectory(prefix="og_w1_eval_") as temp_name:
        temp_dir = Path(temp_name)
        oracle = _build_oracle(repo_root, blobs, temp_dir)
        oracle_meta["build"] = oracle["build_label"]

        c_scores = {}
        for logical_name, blob_name in c_model_map.items():
            c_scores[logical_name] = _eval_rows_c(oracle, blob_name, rows)

        # Zero-drift verification: Python mirrors vs C oracle, all rows.
        for row in rows:
            row_id = row["row_id"]
            for logical_name, score_fn in python_score_fns.items():
                python_score = score_fn(row["features"])
                c_score = c_scores[logical_name][row_id]
                if python_score != c_score:
                    raise RuntimeError(
                        "C/Python drift for row {} model {}: "
                        "python {} != C {}".format(
                            row_id, logical_name, python_score, c_score))

        # MTD probe queries: sample salts, then parity salts.
        queries = []

        def expert_scores_for(row_id):
            return tuple(c_scores["expert_{}".format(i)][row_id]
                         for i in range(max_experts))

        for info in sample_infos:
            scenario = info["scenario"]
            for snap_index, _snap_data in enumerate(
                    scenario["snapshots"]):
                row_id = "sample:{}:{}".format(scenario["id"], snap_index)
                for salt in SAMPLE_SALTS:
                    queries.append({
                        "row_id": row_id,
                        "flow_key_hex": info["key_hex"],
                        "flow_key_bytes": info["key_bytes"],
                        "salt": salt,
                        "expert_scores": expert_scores_for(row_id),
                    })
        for vec_index, candidate in enumerate(parity_candidates):
            row_id = "v{:04d}".format(vec_index)
            key_bytes = candidate["flow_key_bytes"]
            for salt in PARITY_SALTS:
                queries.append({
                    "row_id": row_id,
                    "flow_key_hex": key_bytes.hex(),
                    "flow_key_bytes": key_bytes,
                    "salt": salt,
                    "expert_scores": expert_scores_for(row_id),
                })
        for seed_row in holdout_rows_sorted:
            row_id = "holdout:{}".format(seed_row["id"])
            key_bytes = bytes.fromhex(seed_row["flow_key_hex"])
            for salt in HOLDOUT_SALTS:
                queries.append({
                    "row_id": row_id,
                    "flow_key_hex": seed_row["flow_key_hex"],
                    "flow_key_bytes": key_bytes,
                    "salt": salt,
                    "expert_scores": expert_scores_for(row_id),
                })

        probe_results = _probe_queries_c(oracle, queries)

        # Verify probe results against Python hash/weighted mirrors.
        for query, result in zip(queries, probe_results):
            python_hash = _hash_key_python(
                query["flow_key_bytes"], query["salt"])
            if python_hash != result["flow_hash_u32"]:
                raise RuntimeError(
                    "C hash drift for row {} salt {}: python {} != C {}".format(
                        query["row_id"], _salt_hex(query["salt"]),
                        python_hash, result["flow_hash_u32"]))
            if result["primary_expert"] != python_hash % max_experts:
                raise RuntimeError(
                    "C primary-expert drift for row {}".format(
                        query["row_id"]))

    # Temporary oracle directory has been removed at this point.
    probe_iter = iter(probe_results)

    def next_probe():
        return next(probe_iter)

    def tier1_oracle_for(features, c_tier1_score, python_features=None):
        leaf_index, python_score = _walk_tree(
            tier1["trees"][0], features)
        if python_score != c_tier1_score:
            raise RuntimeError(
                "Tier-1 leaf score drift: python {} != C {}".format(
                    python_score, c_tier1_score))
        if 0 <= leaf_index < len(leaf_class):
            leaf_cls = leaf_class[leaf_index]
        else:
            leaf_cls = 0
        return {
            "leaf_index": leaf_index,
            "score": c_tier1_score,
            "leaf_class": leaf_cls,
            "leaf_class_name": LEAF_CLASS_NAMES.get(leaf_cls, "ESCALATE"),
        }

    def tier05_oracle_for(score):
        return {
            "score": score,
            "verdict": ("DROP" if score > thresholds["tau_05"]
                        else "PASS_TO_NEXT"),
        }

    # ---- sample flows payload ----
    flows_json = []
    for info in sample_infos:
        scenario = info["scenario"]
        snapshots_json = []
        snap_records = []
        for snap_index, snap in enumerate(scenario["snapshots"]):
            row_id = "sample:{}:{}".format(scenario["id"], snap_index)
            features = snap["features"]
            t05 = c_scores["tier05"][row_id]
            t1_oracle = tier1_oracle_for(
                features, c_scores["tier1"][row_id])
            mlp_s = c_scores["tiny_mlp_int8"][row_id]
            mlp_verdict = ("DROP" if mlp_s > thresholds["tau_2_mlp"]
                           else "PASS")
            gbdt_by_salt = {}
            cascade_by_salt = {}
            primaries_by_salt = {}
            for salt in SAMPLE_SALTS:
                result = next_probe()
                scores = tuple(
                    c_scores["expert_{}".format(i)][row_id]
                    for i in range(max_experts))
                entry = _gbdt_mtd_entry(
                    result, scores, expert_primary_weight,
                    expert_other_weight, expert_divisor, thresholds)
                primaries_by_salt[salt] = entry["primary_expert"]
                gbdt_by_salt[_salt_hex(salt)] = entry
                cascade_by_salt[_salt_hex(salt)] = _cascade_for_salt(
                    t05, t1_oracle["leaf_class"], entry["score"], mlp_s,
                    thresholds)
            if (primaries_by_salt[SAMPLE_SALTS[0]]
                    == primaries_by_salt[SAMPLE_SALTS[1]]):
                raise RuntimeError(
                    "sample scenario {}: primary expert must differ "
                    "between salts {} and {}".format(
                        scenario["id"], _salt_hex(SAMPLE_SALTS[0]),
                        _salt_hex(SAMPLE_SALTS[1])))
            meta = _kernel_snapshot_meta(snap)
            snap_records.append({
                "snap": snap,
                "meta": meta,
                "tier05_score": t05,
                "tier1": t1_oracle,
                "mlp_score": mlp_s,
                "mlp_verdict": mlp_verdict,
                "gbdt_by_salt": gbdt_by_salt,
            })
            snapshots_json.append({
                "label": snap["label"],
                "pkt_idx": snap["pkt_idx"],
                "eval_stage": snap["eval_stage"],
                "features": list(features),
                **meta,
                "oracle": {
                    "tier05": tier05_oracle_for(t05),
                    "tier1": t1_oracle,
                    "tiny_mlp_int8": {
                        "score": mlp_s,
                        "verdict": mlp_verdict,
                    },
                    "gbdt_mtd_by_salt": gbdt_by_salt,
                    "cascade_by_salt": cascade_by_salt,
                },
            })
        kernel_live = _kernel_live_replay(snap_records, thresholds)
        for snap_index, snap_json in enumerate(snapshots_json):
            snap_json["oracle"]["kernel_live_by_salt"] = kernel_live[snap_index]
        flows_json.append({
            "id": scenario["id"],
            "title": scenario["title"],
            "category": scenario["category"],
            "subtype": scenario["subtype"],
            "description": scenario["description"],
            "flow_key": _flow_key_object(
                info["ep_a"], info["ep_b"], scenario["proto"]),
            "flow_key_hex": info["key_hex"],
            "snapshots": snapshots_json,
        })

    sample_flows = {
        "schema": SCHEMA_SAMPLES,
        "oracle": oracle_meta,
        "salts": _salt_entries(SAMPLE_SALTS),
        "flows": flows_json,
    }

    # ---- parity vectors payload ----
    vectors_json = []
    tier1_class_counts = Counter()
    gbdt_verdict_counts = Counter()
    mlp_verdict_counts = Counter()
    gbdt_terminal_counts = Counter()
    mlp_terminal_counts = Counter()
    tier05_exact_vectors = 0
    gbdt_exact_entries = 0
    gbdt_exact_vectors = 0
    mlp_exact_vectors = 0
    tier05_near_vectors = 0
    gbdt_near_entries = 0
    gbdt_near_vectors = 0
    mlp_near_vectors = 0
    feature_zero = 0
    feature_negative = 0
    feature_int32_max = 0
    feature_near_int32_min = 0
    category_counts = Counter()

    for vec_index, candidate in enumerate(parity_candidates):
        row_id = "v{:04d}".format(vec_index)
        features = candidate["features"]
        t05 = c_scores["tier05"][row_id]
        t1_oracle = tier1_oracle_for(
            features, c_scores["tier1"][row_id])
        quantized, hidden, python_mlp_score = _mlp_trace(mlp_model, features)
        mlp_s = c_scores["tiny_mlp_int8"][row_id]
        if python_mlp_score != mlp_s:
            raise RuntimeError(
                "TinyMLP trace drift for {}: python {} != C {}".format(
                    row_id, python_mlp_score, mlp_s))

        gbdt_by_salt = {}
        cascade_by_salt = {}
        vector_gbdt_exact = False
        vector_gbdt_near = False
        for salt in PARITY_SALTS:
            result = next_probe()
            scores = tuple(
                c_scores["expert_{}".format(i)][row_id]
                for i in range(max_experts))
            entry = _gbdt_mtd_entry(
                result, scores, expert_primary_weight,
                expert_other_weight, expert_divisor, thresholds)
            gbdt_by_salt[_salt_hex(salt)] = entry
            cascade = _cascade_for_salt(
                t05, t1_oracle["leaf_class"], entry["score"], mlp_s,
                thresholds)
            cascade_by_salt[_salt_hex(salt)] = cascade
            gbdt_verdict_counts[cascade["gbdt"]["verdict"]] += 1
            mlp_verdict_counts[cascade["mlp"]["verdict"]] += 1
            gbdt_terminal_counts[cascade["gbdt"]["terminal_stage"]] += 1
            mlp_terminal_counts[cascade["mlp"]["terminal_stage"]] += 1
            if entry["score"] == thresholds["tau_2_gbdt"]:
                gbdt_exact_entries += 1
                vector_gbdt_exact = True
            if abs(entry["score"] - thresholds["tau_2_gbdt"]) <= THRESHOLD_NEAR_WINDOW:
                gbdt_near_entries += 1
                vector_gbdt_near = True
        if vector_gbdt_exact:
            gbdt_exact_vectors += 1
        if vector_gbdt_near:
            gbdt_near_vectors += 1
        if t05 == thresholds["tau_05"]:
            tier05_exact_vectors += 1
        if abs(t05 - thresholds["tau_05"]) <= THRESHOLD_NEAR_WINDOW:
            tier05_near_vectors += 1
        if mlp_s == thresholds["tau_2_mlp"]:
            mlp_exact_vectors += 1
        if abs(mlp_s - thresholds["tau_2_mlp"]) <= THRESHOLD_NEAR_WINDOW:
            mlp_near_vectors += 1

        tier1_class_counts[t1_oracle["leaf_class"]] += 1
        category_counts[candidate["category"]] += 1
        for value in features:
            if value == 0:
                feature_zero += 1
            if value < 0:
                feature_negative += 1
            if value == INT32_MAX:
                feature_int32_max += 1
            if value == INT32_MIN_GUARD:
                feature_near_int32_min += 1

        vectors_json.append({
            "id": row_id,
            "category": candidate["category"],
            "features": list(features),
            "flow_key_hex": candidate["flow_key_bytes"].hex(),
            "expected": {
                "tier05": tier05_oracle_for(t05),
                "tier1": t1_oracle,
                "tiny_mlp_int8": {
                    "quantized_input": quantized,
                    "hidden_activations": hidden,
                    "score": mlp_s,
                    "verdict": ("DROP" if mlp_s > thresholds["tau_2_mlp"]
                                else "PASS"),
                },
                "gbdt_mtd_by_salt": gbdt_by_salt,
                "cascade_by_salt": cascade_by_salt,
            },
        })

    # ---- held-out replay payload (holdout probes consumed here) ----
    holdout_samples = []
    for seed_row in holdout_rows_sorted:
        row_id = "holdout:{}".format(seed_row["id"])
        features = list(seed_row["features"])
        t05 = c_scores["tier05"][row_id]
        t1_oracle = tier1_oracle_for(features, c_scores["tier1"][row_id])
        mlp_s = c_scores["tiny_mlp_int8"][row_id]
        gbdt_scores = []
        offline_verdicts = []
        gbdt_s0_entry = None
        for salt in HOLDOUT_SALTS:
            result = next_probe()
            scores = tuple(
                c_scores["expert_{}".format(i)][row_id]
                for i in range(max_experts))
            entry = _gbdt_mtd_entry(
                result, scores, expert_primary_weight,
                expert_other_weight, expert_divisor, thresholds)
            gbdt_scores.append(entry["score"])
            offline_verdicts.append(entry["verdict"])
            if salt == SALT_ZERO:
                gbdt_s0_entry = entry
        if gbdt_s0_entry is None:
            raise RuntimeError(
                "holdout {} missing salt-zero GBDT entry".format(
                    seed_row["id"]))
        meta = _kernel_snapshot_meta({
            "features": features,
            "pkt_idx": seed_row["pkt_idx"],
            "eval_stage": seed_row["eval_stage"],
        })
        if meta["kernel_dispatch_stage"] != seed_row["dispatch_stage"]:
            raise RuntimeError(
                "holdout {} dispatch drift: recomputed {} != seed {}".format(
                    seed_row["id"], meta["kernel_dispatch_stage"],
                    seed_row["dispatch_stage"]))
        dispatch = meta["kernel_dispatch_stage"]
        if dispatch == "none_unevaluated":
            live_verdict = "XDP_PASS"
            live_terminal = "entry_unevaluated_pass"
        elif dispatch in ("early_pkt1", "early_pkt3"):
            live_verdict = ("XDP_DROP" if t05 > thresholds["tau_05"]
                            else "XDP_PASS")
            live_terminal = "tier05"
        elif t1_oracle["leaf_class"] == 2:
            live_verdict = "XDP_DROP"
            live_terminal = "tier1"
        elif t1_oracle["leaf_class"] == 1:
            live_verdict = "XDP_PASS"
            live_terminal = "tier1"
        else:
            live_verdict = ("XDP_DROP"
                            if gbdt_s0_entry["verdict"] == "DROP"
                            else "XDP_PASS")
            live_terminal = "tier2_gbdt"
        sample_json = {
            "id": seed_row["id"],
            "family": seed_row["family"],
            "subtype": seed_row["subtype"],
            "ground_truth": seed_row["ground_truth"],
            "pkt_idx": seed_row["pkt_idx"],
            "eval_stage": seed_row["eval_stage"],
            "kernel_dispatch_stage": meta["kernel_dispatch_stage"],
            "is_live_kernel_eval_point": meta["is_live_kernel_eval_point"],
            "flow_key_hex": seed_row["flow_key_hex"],
            "features": features,
            "oracle": {
                "tier05_score": t05,
                "tier1_leaf_class": t1_oracle["leaf_class"],
                "tier1_leaf_index": t1_oracle["leaf_index"],
                "mlp_score": mlp_s,
                "gbdt_score_by_salt": ",".join(
                    str(score) for score in gbdt_scores),
                "offline_verdict_gbdt_by_salt": ",".join(offline_verdicts),
                "offline_verdict_mlp": (
                    "DROP" if mlp_s > thresholds["tau_2_mlp"] else "PASS"),
                "live_verdict_gbdt_s0": live_verdict,
                "live_terminal_gbdt_s0": live_terminal,
            },
        }
        # Per-sample overlap flag omitted entirely: the 12 flagged ids
        # are carried explicitly in provenance sample_ids (see the
        # provenance sanity checks below) and summary counts.  Keeping
        # the optional per-sample flag would exceed the size budget
        # verified after holdout_payload assembly.
        holdout_samples.append(sample_json)
    if len(holdout_samples) != 240:
        raise RuntimeError(
            "holdout sample count {} != 240".format(len(holdout_samples)))
    families_json = {}
    for slug, family_id in (
            ("benign", 0), ("availability_dos", 1),
            ("confidentiality_exfil_c2", 2), ("integrity_scan_abuse", 3)):
        members = [r for r in holdout_rows_sorted if r["family"] == slug]
        for member in members:
            if member["family_id"] != family_id:
                raise RuntimeError(
                    "holdout {} family_id drift: {} != {}".format(
                        member["id"], member["family_id"], family_id))
        families_json[slug] = {
            "id": family_id,
            "n_samples": len(members),
            "n_benign": sum(
                1 for r in members if r["ground_truth"] == 0),
            "n_attack": sum(
                1 for r in members if r["ground_truth"] == 1),
        }
    _n_benign = sum(
        1 for r in holdout_rows_sorted if r["ground_truth"] == 0)
    _n_attack = sum(
        1 for r in holdout_rows_sorted if r["ground_truth"] == 1)
    if _n_benign + _n_attack != len(holdout_samples):
        raise RuntimeError("holdout ground-truth counts do not sum to samples")
    _n_live = sum(
        1 for s in holdout_samples if s["is_live_kernel_eval_point"])
    _n_overlap = sum(
        1 for r in holdout_rows_sorted
        if r["overlap_with_sample_scenarios"])
    holdout_provenance = copy.deepcopy(holdout_provenance_seed)
    if holdout_provenance.get("n_samples") != len(holdout_samples) \
            or holdout_provenance.get("n_benign") != _n_benign \
            or holdout_provenance.get("n_attack") != _n_attack:
        raise RuntimeError("holdout provenance counts drift from seed rows")
    _expected_family_counts = {
        slug: families_json[slug]["n_samples"] for slug in families_json}
    if holdout_provenance.get("family_counts") != _expected_family_counts:
        raise RuntimeError("holdout provenance family_counts drift")
    _subtype_counter = Counter(
        r["subtype"] for r in holdout_rows_sorted)
    if holdout_provenance.get("subtype_counts") != dict(_subtype_counter):
        raise RuntimeError("holdout provenance subtype_counts drift")
    _dispatch_counter = Counter(
        r["dispatch_stage"] for r in holdout_rows_sorted)
    if holdout_provenance.get("dispatch_stage_counts") != dict(
            _dispatch_counter):
        raise RuntimeError(
            "holdout provenance dispatch_stage_counts drift")
    _overlap_prov = holdout_provenance.get(
        "overlap_with_sample_scenarios")
    if not isinstance(_overlap_prov, dict):
        raise RuntimeError(
            "holdout provenance overlap missing or not an object")
    if _overlap_prov.get("n_rows") != _n_overlap:
        raise RuntimeError(
            "holdout provenance overlap count drift")
    _flagged_overlap_ids = [
        r["id"] for r in holdout_rows_sorted
        if r["overlap_with_sample_scenarios"]]
    if _overlap_prov.get("sample_ids") != _flagged_overlap_ids:
        raise RuntimeError(
            "holdout provenance overlap sample_ids drift")
    holdout_summary = {
        "n_samples": len(holdout_samples),
        "n_benign": _n_benign,
        "n_attack": _n_attack,
        "n_live_kernel_eval_points": _n_live,
        "n_overlap_with_sample_scenarios": _n_overlap,
    }
    if holdout_summary["n_benign"] + holdout_summary["n_attack"] \
            != holdout_summary["n_samples"]:
        raise RuntimeError("holdout summary counts do not sum")
    holdout_payload = {
        "schema": SCHEMA_HOLDOUT,
        "abi_sha256": abi_sha256_declared,
        "provenance": holdout_provenance,
        "thresholds": dict(thresholds),
        "salts": _salt_entries(HOLDOUT_SALTS),
        "families": families_json,
        "summary": holdout_summary,
        "samples": holdout_samples,
    }
    _holdout_text = json.dumps(
        holdout_payload, indent=2, sort_keys=True) + "\n"
    if len(_holdout_text.encode("utf-8")) > HOLDOUT_MAX_JSON_BYTES:
        raise RuntimeError(
            "holdout payload size {} exceeds {} bytes".format(
                len(_holdout_text.encode("utf-8")),
                HOLDOUT_MAX_JSON_BYTES))

    try:
        next_probe()
    except StopIteration:
        pass
    else:
        raise RuntimeError("internal error: unused MTD probe results")

    coverage = {
        "tier1_leaf_class_counts": {
            str(code): int(tier1_class_counts.get(code, 0))
            for code in (0, 1, 2)
        },
        "tier1_leaf_class_present": sorted(
            int(code) for code in tier1_class_counts
            if tier1_class_counts[code] > 0),
        "cascade_gbdt_verdict_counts": {
            verdict: int(gbdt_verdict_counts.get(verdict, 0))
            for verdict in ("XDP_DROP", "XDP_PASS")
        },
        "cascade_mlp_verdict_counts": {
            verdict: int(mlp_verdict_counts.get(verdict, 0))
            for verdict in ("XDP_DROP", "XDP_PASS")
        },
        "cascade_terminal_stage_counts_gbdt": {
            stage: int(gbdt_terminal_counts.get(stage, 0))
            for stage in ("tier05", "tier1", "tier2_gbdt")
        },
        "cascade_terminal_stage_counts_mlp": {
            stage: int(mlp_terminal_counts.get(stage, 0))
            for stage in ("tier05", "tier1", "tier2_mlp")
        },
        "threshold_near_window": THRESHOLD_NEAR_WINDOW,
        "threshold_exact": {
            "tier05_exact_vectors": tier05_exact_vectors,
            "gbdt_exact_entries": gbdt_exact_entries,
            "gbdt_exact_vectors": gbdt_exact_vectors,
            "mlp_exact_vectors": mlp_exact_vectors,
        },
        "threshold_near": {
            "tier05_near_vectors": tier05_near_vectors,
            "gbdt_near_entries": gbdt_near_entries,
            "gbdt_near_vectors": gbdt_near_vectors,
            "mlp_near_vectors": mlp_near_vectors,
        },
        "feature_values": {
            "zero_count": feature_zero,
            "negative_count": feature_negative,
            "int32_max_count": feature_int32_max,
            "near_int32_min_count": feature_near_int32_min,
        },
        "category_counts": {
            category: int(count)
            for category, count in sorted(category_counts.items())
        },
    }

    parity_payload = {
        "schema": SCHEMA_PARITY,
        "oracle": oracle_meta,
        "salts": _salt_entries(PARITY_SALTS),
        "count": len(vectors_json),
        "vectors": vectors_json,
        "coverage": coverage,
    }

    return {
        "models_v2_bundle": models_bundle,
        "receipts_summary": receipts_summary,
        "sample_flows": sample_flows,
        "parity_vectors_500": parity_payload,
        "holdout_replay": holdout_payload,
    }


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def build_all(repo_root, out_root=None):
    """Build all five payloads and write them under ``out_root``.

    ``out_root`` defaults to ``repo_root``.  When given, it is treated as
    an alternate root with the same relative layout, i.e. files land at
    ``<out_root>/web/public/data/...`` and
    ``<out_root>/web/tests/fixtures/...``.  Only those five files are
    written.  Returns ``{relative_posix_path: written_path}``.
    """
    repo_root = Path(repo_root)
    root = repo_root if out_root is None else Path(out_root)
    payloads = build_payloads(repo_root)
    written = {}
    for key, rel_path in DEFAULT_OUTPUTS:
        destination = root / rel_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(payloads[key], indent=2, sort_keys=True) + "\n"
        destination.write_bytes(text.encode("utf-8"))
        written[rel_path.as_posix()] = destination
    return written


export_all = build_all


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Export the OrthoGuard-XDP v2 web bundle (models, receipts, "
            "sample flows, parity vectors, holdout replay) from the "
            "frozen headers and "
            "receipts."))
    default_repo = Path(__file__).resolve().parents[1]
    parser.add_argument(
        "--repo-root", default=str(default_repo),
        help="repository root containing common/, docs/receipts/, "
             "tools/ and data_plane/ (default: parent of scripts/)")
    parser.add_argument(
        "--out-root", default=None,
        help="output root with the same relative layout as the repo "
             "(default: repo root)")
    args = parser.parse_args(argv)
    written = build_all(args.repo_root, args.out_root)
    for rel_path in sorted(written):
        print(written[rel_path])
    return 0


if __name__ == "__main__":
    sys.exit(main())
