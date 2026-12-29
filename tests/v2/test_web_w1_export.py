"""W1 Track A web-export tests.

Non-destructive: the exporter is always regenerated into a pytest temp
directory and the repository is only read.  Stored sample/parity scores
are cross-checked with an independent Python recomputation that walks
the trees / TinyMLP straight from the exported JSON bundle (no C oracle
and no capture corpus needed for the assertions themselves).
"""

import hashlib
import importlib.util
import json
import re
import shutil
import struct
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPORTER_PATH = REPO_ROOT / "scripts" / "v2_export_web_bundle.py"

EXPORTED_HEADER = "common/og_models_v2_exported.h"
ABI_HEADER = "common/og_abi_v2.h"
ABI_HASH_HEADER = "common/og_abi_v2_hash.h"
ORACLE_TOOL = "tools/og_eval_v2/og_eval_v2.c"

EXPECTED_THRESHOLDS = {"tau_05": -2965, "tau_2_gbdt": 558, "tau_2_mlp": 599}
EXPECTED_SAMPLE_IDS = [
    "benign_http_keepalive",
    "benign_cdn_dns",
    "dns_tunneling_attack",
    "fast_multi_port_scan",
    "high_rate_syn_udp_flood",
    "sustained_bulk_exfiltration",
]
EXPECTED_SNAPSHOT_PLAN = {
    "benign_http_keepalive": [(3, 2), (38, 4), (70, 4)],
    "benign_cdn_dns": [(1, 1), (2, 2)],
    "dns_tunneling_attack": [(1, 1), (2, 2)],
    "fast_multi_port_scan": [(2, 2)],
    "high_rate_syn_udp_flood": [(2, 2)],
    "sustained_bulk_exfiltration": [(3, 2), (38, 4)],
}
EXPECTED_PARITY_SALTS = [
    {"hex": "0x00000000", "u32": 0},
    {"hex": "0x3c6ef372", "u32": 1013904242},
    {"hex": "0x9e3779b9", "u32": 2654435769},
    {"hex": "0xffffffff", "u32": 4294967295},
]
VERIFIER_PROGRAM_NAMES = [
    "xdp_og_v2_entry",
    "xdp_og_v2_t05",
    "xdp_og_v2_tier1",
    "xdp_og_v2_gbdt",
    "xdp_og_v2_mlp",
    "tc_og_v2_egress",
]
LEAF_CLASS_NAMES = {0: "ESCALATE", 1: "CLEAR_BENIGN", 2: "CLEAR_ATTACK"}


def _load_exporter():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "v2_export_web_bundle_under_test", EXPORTER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EXPORTER = _load_exporter()


def _sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _load_repo_json(rel):
    return json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    if shutil.which("gcc") is None and shutil.which("cc") is None:
        pytest.skip("gcc/cc unavailable: exporter C oracle cannot be built")
    out_root = tmp_path_factory.mktemp("og_w1_generated")
    written = EXPORTER.build_all(REPO_ROOT, out_root)
    payloads = {}
    raw = {}
    for _key, rel in EXPORTER.DEFAULT_OUTPUTS:
        rel_posix = rel.as_posix()
        data = (out_root / rel).read_bytes()
        raw[rel_posix] = data
        payloads[rel_posix] = json.loads(data.decode("utf-8"))
    return {"root": out_root, "written": written,
            "payloads": payloads, "raw": raw}


@pytest.fixture(scope="module")
def models_payload(generated):
    return generated["payloads"]["web/public/data/models_v2_bundle.json"]


@pytest.fixture(scope="module")
def receipts_payload(generated):
    return generated["payloads"]["web/public/data/receipts_summary.json"]


@pytest.fixture(scope="module")
def samples_payload(generated):
    return generated["payloads"]["web/public/data/sample_flows.json"]


@pytest.fixture(scope="module")
def parity_payload(generated):
    return generated["payloads"]["web/tests/fixtures/parity_vectors_500.json"]


# ---------------------------------------------------------------------------
# Independent (bundle-driven) Python oracle used for cross-checks
# ---------------------------------------------------------------------------

def _walk_tree_json(tree, features):
    # Bounded mirror of the exporter walk (and of the C walks, which
    # reject node indices >= n_nodes and features >= OG_V2_FEAT_PAD=32
    # before indexing): at most len(nodes) + 1 steps, so a cyclic or
    # malformed tree raises instead of hanging the test oracle.
    nodes = tree["nodes"]
    if not nodes:
        raise ValueError("GBDT tree has no nodes (root out of range)")
    idx = tree["root"]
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
        if feature >= 32 or feature >= len(features):
            raise ValueError(
                "GBDT tree node {}: feature {} out of range "
                "(feature_pad={}, n_features={})".format(
                    idx, feature, 32, len(features)))
        idx = (node["left"] if features[feature] <= node["threshold"]
               else node["right"])
    raise RuntimeError(
        "GBDT tree walk exhausted {} steps (len(nodes)+1) without "
        "reaching a leaf; cyclic or malformed tree".format(max_steps))


def _eval_gbdt_json(trees, features):
    total = 0
    for tree in trees:
        _idx, leaf_score = _walk_tree_json(tree, features)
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


def _mlp_from_bundle(bundle, features):
    mlp = bundle["tiny_mlp_int8"]
    act = []
    for i in range(mlp["n_in"]):
        q = ((_ilog2_q4(features[i]) - mlp["mean_q4"][i])
             * mlp["inv_std_q8"][i]) >> 8
        act.append(max(-127, min(127, q)))
    quantized = list(act)
    hidden = []
    layers = mlp["layers"]
    for layer_index, layer in enumerate(layers):
        is_last = layer_index == len(layers) - 1
        nxt = []
        for out_index in range(layer["out_dim"]):
            acc = layer["bias"][out_index]
            row = layer["weights"][out_index]
            for i in range(layer["in_dim"]):
                acc += row[i] * act[i]
            acc >>= layer["shift"]
            if layer["relu"] and acc < 0:
                acc = 0
            nxt.append(acc)
        act = nxt
        if not is_last:
            hidden.append(list(act))
    return quantized, hidden, act[0]


def _hash_flow_key(flow_key_hex, salt):
    data = bytes.fromhex(flow_key_hex)
    assert len(data) == 44
    h = (2166136261 ^ (salt & 0xFFFFFFFF)) & 0xFFFFFFFF
    for byte in data:
        h ^= byte
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x7FEB352D) & 0xFFFFFFFF
    h ^= h >> 15
    return h & 0xFFFFFFFF


def _expected_from_bundle(bundle, features, flow_key_hex, salts):
    thresholds = bundle["thresholds"]
    weight_primary = bundle["gbdt_mtd"]["weights"][0]
    weight_other = bundle["gbdt_mtd"]["weights"][1]
    divisor = bundle["gbdt_mtd"]["divisor"]
    n_experts = bundle["gbdt_mtd"]["n_experts"]

    tier05_score = _eval_gbdt_json(bundle["tier0_5"]["trees"], features)
    tier1_tree = bundle["tier1"]["trees"][0]
    leaf_index, tier1_score = _walk_tree_json(tier1_tree, features)
    leaf_class = bundle["tier1"]["leaf_class"][leaf_index]
    quantized, hidden, mlp_score = _mlp_from_bundle(bundle, features)
    expert_scores = [
        _eval_gbdt_json(bundle["gbdt_mtd"]["experts"][i]["trees"], features)
        for i in range(n_experts)
    ]

    tier05 = {
        "score": tier05_score,
        "verdict": ("DROP" if tier05_score > thresholds["tau_05"]
                    else "PASS_TO_NEXT"),
    }
    tier1 = {
        "leaf_index": leaf_index,
        "score": tier1_score,
        "leaf_class": leaf_class,
        "leaf_class_name": LEAF_CLASS_NAMES.get(leaf_class, "ESCALATE"),
    }

    gbdt_by_salt = {}
    cascade_by_salt = {}
    for salt_entry in salts:
        salt = salt_entry["u32"]
        salt_hex = salt_entry["hex"]
        flow_hash = _hash_flow_key(flow_key_hex, salt)
        primary = flow_hash % n_experts
        numerator = sum(
            (weight_primary if e == primary else weight_other) * score
            for e, score in enumerate(expert_scores))
        if numerator < 0:
            weighted = -((abs(numerator) + divisor - 1) // divisor)
        else:
            weighted = numerator // divisor
        order = [primary] + [e for e in range(n_experts) if e != primary]
        gbdt_by_salt[salt_hex] = {
            "flow_hash_u32": flow_hash,
            "primary_expert": primary,
            "expert_order": order,
            "expert_scores": list(expert_scores),
            "weighted_numerator": numerator,
            "score": weighted,
            "verdict": ("DROP" if weighted > thresholds["tau_2_gbdt"]
                        else "PASS"),
        }
        if tier05_score > thresholds["tau_05"]:
            cascade = {
                "gbdt": {"verdict": "XDP_DROP", "terminal_stage": "tier05"},
                "mlp": {"verdict": "XDP_DROP", "terminal_stage": "tier05"},
            }
        elif leaf_class == 2:
            cascade = {
                "gbdt": {"verdict": "XDP_DROP", "terminal_stage": "tier1"},
                "mlp": {"verdict": "XDP_DROP", "terminal_stage": "tier1"},
            }
        elif leaf_class == 1:
            cascade = {
                "gbdt": {"verdict": "XDP_PASS", "terminal_stage": "tier1"},
                "mlp": {"verdict": "XDP_PASS", "terminal_stage": "tier1"},
            }
        else:
            cascade = {
                "gbdt": {
                    "verdict": (
                        "XDP_DROP" if weighted > thresholds["tau_2_gbdt"]
                        else "XDP_PASS"),
                    "terminal_stage": "tier2_gbdt",
                },
                "mlp": {
                    "verdict": (
                        "XDP_DROP" if mlp_score > thresholds["tau_2_mlp"]
                        else "XDP_PASS"),
                    "terminal_stage": "tier2_mlp",
                },
            }
        cascade_by_salt[salt_hex] = cascade

    return {
        "tier05": tier05,
        "tier1": tier1,
        "quantized_input": quantized,
        "hidden_activations": hidden,
        "mlp_score": mlp_score,
        "mlp_verdict": ("DROP" if mlp_score > thresholds["tau_2_mlp"]
                        else "PASS"),
        "gbdt_mtd_by_salt": gbdt_by_salt,
        "cascade_by_salt": cascade_by_salt,
    }


def _assert_row_matches_bundle(bundle, features, flow_key_hex, salts,
                               stored_tier05, stored_tier1, stored_mlp,
                               stored_gbdt, stored_cascade,
                               expect_mlp_trace=False):
    expected = _expected_from_bundle(bundle, features, flow_key_hex, salts)
    assert stored_tier05 == expected["tier05"]
    assert stored_tier1 == expected["tier1"]
    assert stored_mlp["score"] == expected["mlp_score"]
    assert stored_mlp["verdict"] == expected["mlp_verdict"]
    if expect_mlp_trace:
        assert stored_mlp["quantized_input"] == expected["quantized_input"]
        assert (stored_mlp["hidden_activations"]
                == expected["hidden_activations"])
    assert stored_gbdt == expected["gbdt_mtd_by_salt"]
    assert stored_cascade == expected["cascade_by_salt"]


# ---------------------------------------------------------------------------
# Determinism / committed outputs / formatting
# ---------------------------------------------------------------------------

def test_generated_outputs_match_committed(generated):
    missing = []
    for _key, rel in EXPORTER.DEFAULT_OUTPUTS:
        if not (REPO_ROOT / rel).exists():
            missing.append(rel.as_posix())
    if missing:
        pytest.skip(
            "committed web outputs not generated yet ({}); run "
            "python3 scripts/v2_export_web_bundle.py".format(
                ", ".join(missing)))
    for _key, rel in EXPORTER.DEFAULT_OUTPUTS:
        rel_posix = rel.as_posix()
        assert (REPO_ROOT / rel).read_bytes() == generated["raw"][rel_posix]
    assert set(generated["written"]) == {
        rel.as_posix() for _key, rel in EXPORTER.DEFAULT_OUTPUTS}


def test_build_all_is_deterministic_and_formatted(generated, tmp_path):
    written = EXPORTER.build_all(REPO_ROOT, tmp_path)
    assert set(written) == set(generated["raw"])
    for rel_posix, raw_bytes in generated["raw"].items():
        regenerated = (tmp_path / rel_posix).read_bytes()
        assert regenerated == raw_bytes
        text = regenerated.decode("utf-8")
        assert text.endswith("\n")
        assert not text.endswith("\n\n")
        parsed = json.loads(text)
        assert text == json.dumps(parsed, indent=2, sort_keys=True) + "\n"


def test_exporter_has_no_corpus_dependency():
    source = EXPORTER_PATH.read_text(encoding="utf-8")
    lowered = source.lower()
    assert "pyarrow" not in lowered
    assert "parquet" not in lowered
    assert "pandas" not in lowered
    assert "datasets/" not in source


# ---------------------------------------------------------------------------
# Malformed GBDT tree guards (bounded walks + blob range validation)
# ---------------------------------------------------------------------------

def _gbdt_blob_bytes(nodes):
    blob = struct.pack("<IIII", 0x324D474F, 0, 1, 10)
    blob += struct.pack("<I", len(nodes))
    for feature, threshold, left, right, leaf_score in nodes:
        blob += struct.pack(
            "<iiiii", feature, threshold, left, right, leaf_score)
    return blob


def test_walk_tree_cyclic_tree_raises():
    cyclic = {
        "root": 0,
        "nodes": [
            {"feature": 0, "threshold": 0, "left": 0, "right": 0,
             "leaf_score": 0},
        ],
    }
    with pytest.raises(RuntimeError, match="exhausted"):
        EXPORTER._walk_tree(cyclic, [0] * 30)
    with pytest.raises(RuntimeError, match="exhausted"):
        _walk_tree_json(cyclic, [0] * 30)


def test_walk_tree_invalid_child_or_feature_raises():
    features = [0] * 30
    leaf = {"feature": -1, "threshold": 0, "left": -1, "right": -1,
            "leaf_score": 3}

    bad_child = {
        "root": 0,
        "nodes": [
            {"feature": 0, "threshold": 0, "left": 99, "right": 1,
             "leaf_score": 0},
            leaf,
        ],
    }
    with pytest.raises(ValueError, match="out of range"):
        EXPORTER._walk_tree(bad_child, features)
    with pytest.raises(ValueError, match="out of range"):
        _walk_tree_json(bad_child, features)

    bad_feature = {
        "root": 0,
        "nodes": [
            {"feature": 32, "threshold": 0, "left": 1, "right": 1,
             "leaf_score": 0},
            leaf,
        ],
    }
    with pytest.raises(ValueError, match="feature 32 out of range"):
        EXPORTER._walk_tree(bad_feature, features)
    with pytest.raises(ValueError, match="feature 32 out of range"):
        _walk_tree_json(bad_feature, features)


def test_parse_gbdt_blob_invalid_child_or_feature_raises():
    leaf = (-1, 0, -1, -1, 7)

    # Sanity: a well-formed blob parses (the cases below fail on the
    # injected ranges, not on the shared blob scaffolding).
    parsed = EXPORTER._parse_gbdt_blob(
        "ok_model", _gbdt_blob_bytes([(0, 0, 1, 1, 0), leaf]))
    assert parsed["trees"][0]["nodes"][1]["leaf_score"] == 7

    with pytest.raises(ValueError, match="left child 99 out of range"):
        EXPORTER._parse_gbdt_blob(
            "bad_child_model", _gbdt_blob_bytes([(0, 0, 99, 1, 0), leaf]))

    with pytest.raises(ValueError, match="feature 32 out of range"):
        EXPORTER._parse_gbdt_blob(
            "bad_feature_model", _gbdt_blob_bytes([(32, 0, 1, 1, 0), leaf]))

    empty_blob = struct.pack("<IIII", 0x324D474F, 0, 1, 10)
    empty_blob += struct.pack("<I", 0)
    with pytest.raises(ValueError, match="out of range"):
        EXPORTER._parse_gbdt_blob("empty_model", empty_blob)


# ---------------------------------------------------------------------------
# Models bundle
# ---------------------------------------------------------------------------

def _parse_header_defines(text):
    return {
        name: int(value) for name, value in re.findall(
            r"^#define\s+(OG_EXPORTED_[A-Z0-9_]+)\s+(-?\d+)\s*$",
            text, re.MULTILINE)
    }


def _parse_header_array(text, name):
    match = re.search(
        r"\b{}\[\d*\]\s*=\s*\{{(.*?)\}}\s*;".format(re.escape(name)),
        text, re.DOTALL)
    assert match, name
    return [int(tok) for tok in re.findall(r"-?\d+", match.group(1))]


def _blob_header(text, name):
    data = bytes(_parse_header_array(text, name))
    magic, kind, n_units, score_shift = struct.unpack_from("<IIII", data, 0)
    return {"magic": magic, "kind": kind, "n_units": n_units,
            "score_shift": score_shift, "length": len(data)}


def test_models_bundle_schema_provenance_and_thresholds(models_payload):
    bundle = models_payload
    assert bundle["schema"] == "orthoguard-v2-web-models/1"

    source = bundle["source"]
    for header_key, sha_key in (
            ("exported_header", "exported_header_sha256"),
            ("abi_header", "abi_header_sha256"),
            ("features_header", "features_header_sha256"),
            ("abi_hash_header", "abi_hash_header_sha256")):
        rel = source[header_key]
        assert (REPO_ROOT / rel).exists(), rel
        assert source[sha_key] == _sha256_file(REPO_ROOT / rel)
    abi_hash_text = (REPO_ROOT / source["abi_hash_header"]).read_text(
        encoding="utf-8")
    declared = re.search(r'OG_ABI_V2_SHA256\s+"([0-9a-fA-F]+)"',
                         abi_hash_text)
    assert declared
    assert source["abi_sha256"] == declared.group(1).lower()

    exported_text = (REPO_ROOT / EXPORTED_HEADER).read_text(encoding="utf-8")
    defines = _parse_header_defines(exported_text)
    parsed_thresholds = {
        "tau_05": defines["OG_EXPORTED_TAU_05"],
        "tau_2_gbdt": defines["OG_EXPORTED_TAU_2_GBDT"],
        "tau_2_mlp": defines["OG_EXPORTED_TAU_2_MLP"],
    }
    assert bundle["thresholds"] == parsed_thresholds
    assert bundle["thresholds"] == EXPECTED_THRESHOLDS


def test_models_bundle_features_and_architecture(models_payload):
    bundle = models_payload
    abi_text = (REPO_ROOT / ABI_HEADER).read_text(encoding="utf-8")

    name_start = abi_text.index("OG_V2_FEATURE_NAMES")
    name_end = abi_text.index("};", name_start)
    expected_names = re.findall(r'"([^"]+)"', abi_text[name_start:name_end])
    enum_start = abi_text.index("enum og_v2_feature_id")
    enum_end = abi_text.index("};", enum_start)
    expected_enums = {
        int(idx): name for name, idx in re.findall(
            r"(OG_F_[A-Z0-9_]+)\s*=\s*(\d+)", abi_text[enum_start:enum_end])
    }

    features = bundle["features"]
    assert len(features) == 30
    for index, entry in enumerate(features):
        assert entry["index"] == index
        assert entry["key"] == "f{}".format(index)
        assert entry["name"] == expected_names[index]
        assert entry["enum"] == expected_enums[index]
        assert entry["unit"]
        assert entry["role"]

    idx_start = abi_text.index("OG_V2_TIER05_INDICES")
    brace = abi_text.index("{", idx_start)
    idx_end = abi_text.index("};", idx_start)
    expected_indices = [int(tok) for tok in
                        re.findall(r"\d+", abi_text[brace:idx_end])]
    assert bundle["tier05_indices"] == expected_indices
    assert bundle["tier05_indices"] == list(range(18, 28))

    assert bundle["model_architecture"] == {
        "score_shift": 10,
        "tier05_trees": 8,
        "tier1_trees": 1,
        "mtd_experts": 3,
        "mtd_trees_per_expert": 6,
        "mtd_weights": [24, 13, 13],
        "mtd_divisor": 50,
        "mlp_layers": 3,
        "tier1_leaf_class_len": 64,
    }


def test_models_bundle_trees_and_mlp(models_payload):
    bundle = models_payload
    exported_text = (REPO_ROOT / EXPORTED_HEADER).read_text(encoding="utf-8")

    def check_gbdt(section, blob_name, expected_trees):
        header = _blob_header(exported_text, blob_name)
        assert section["name"] == blob_name
        assert section["n_trees"] == expected_trees == header["n_units"]
        assert section["score_shift"] == header["score_shift"] == 10
        assert len(section["trees"]) == expected_trees
        for tree_index, tree in enumerate(section["trees"]):
            assert tree["tree_index"] == tree_index
            assert tree["root"] == 0
            assert tree["n_nodes"] == len(tree["nodes"]) > 0
            for node in tree["nodes"]:
                assert set(node) == {
                    "feature", "threshold", "left", "right", "leaf_score"}
                assert all(isinstance(v, int) for v in node.values())
                assert node["feature"] == -1 or 0 <= node["feature"] < 30

    check_gbdt(bundle["tier0_5"], "og_model_tier0_5", 8)
    tier05_features = {
        node["feature"]
        for tree in bundle["tier0_5"]["trees"]
        for node in tree["nodes"]
        if node["feature"] >= 0
    }
    assert tier05_features.issubset(set(bundle["tier05_indices"]))

    check_gbdt(bundle["tier1"], "og_model_tier1_eps05", 1)
    expected_leaf_class = _parse_header_array(
        exported_text, "og_exported_tier1_leaf_class")
    assert bundle["tier1"]["leaf_class"] == expected_leaf_class
    assert len(bundle["tier1"]["leaf_class"]) == 64
    assert set(bundle["tier1"]["leaf_class"]).issubset({0, 1, 2})
    assert bundle["tier1"]["leaf_class_names"] == {
        "0": "ESCALATE", "1": "CLEAR_BENIGN", "2": "CLEAR_ATTACK"}

    gbdt_mtd = bundle["gbdt_mtd"]
    assert gbdt_mtd["n_experts"] == 3
    assert gbdt_mtd["n_trees_per_expert"] == 6
    assert gbdt_mtd["weights"] == [24, 13, 13]
    assert gbdt_mtd["divisor"] == 50
    assert [e["expert_index"] for e in gbdt_mtd["experts"]] == [0, 1, 2]
    for expert in gbdt_mtd["experts"]:
        blob_name = "og_model_expert_{}".format(expert["expert_index"])
        header = _blob_header(exported_text, blob_name)
        assert expert["name"] == blob_name
        assert expert["score_shift"] == header["score_shift"] == 10
        assert header["n_units"] == 6
        assert len(expert["trees"]) == 6
        for tree in expert["trees"]:
            assert tree["n_nodes"] == len(tree["nodes"]) > 0

    mlp = bundle["tiny_mlp_int8"]
    mlp_header = _blob_header(exported_text, "og_model_tiny_mlp_int8")
    assert mlp_header["kind"] == 1
    assert mlp["name"] == "og_model_tiny_mlp_int8"
    assert mlp["kind"] == "mlp"
    assert mlp["n_layers"] == 3 == mlp_header["n_units"]
    assert mlp["n_in"] == 30
    assert mlp["score_shift"] == 10
    assert len(mlp["mean_q4"]) == 30
    assert len(mlp["inv_std_q8"]) == 30
    dims = [(layer["in_dim"], layer["out_dim"]) for layer in mlp["layers"]]
    assert dims == [(30, 16), (16, 8), (8, 1)]
    assert [layer["relu"] for layer in mlp["layers"]] == [True, True, False]
    assert [layer["layer_index"] for layer in mlp["layers"]] == [0, 1, 2]
    for layer in mlp["layers"]:
        assert len(layer["weights"]) == layer["out_dim"]
        assert all(len(row) == layer["in_dim"] for row in layer["weights"])
        assert all(-128 <= w <= 127
                   for row in layer["weights"] for w in row)
        assert len(layer["bias"]) == layer["out_dim"]
        assert isinstance(layer["shift"], int)

    check_gbdt(bundle["t4_ablation"]["vanilla"], "og_model_vanilla", 1)
    check_gbdt(bundle["t4_ablation"]["advtrain"], "og_model_advtrain", 1)
    check_gbdt(bundle["t4_ablation"]["static_gbdt"],
               "og_model_static_gbdt", 12)
    check_gbdt(bundle["tier1_alt_eps0"], "og_model_tier1_eps0", 1)


# ---------------------------------------------------------------------------
# Receipts summary
# ---------------------------------------------------------------------------

def test_receipts_summary_matches_source_receipts(receipts_payload):
    summary = receipts_payload
    assert summary["schema"] == "orthoguard-v2-web-receipts/1"

    expected_provenance = [
        "docs/receipts/v2/phase5/latency-10trial-stats.json",
        "docs/receipts/v2/phase5/t4-5trial-stats.json",
        "docs/receipts/v2/phase4c/live-redteam-metrics.json",
        "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt",
        "docs/receipts/v2/phase4c/phase2-errata-rescore.json",
        "docs/receipts/v2/phase4a2/phase2-errata-rescore.json",
        "docs/receipts/v2/phase4a2/phase2-full-run-eval.json",
    ]
    assert [p["path"] for p in summary["provenance"]] == expected_provenance
    for entry in summary["provenance"]:
        assert entry["sha256"] == _sha256_file(REPO_ROOT / entry["path"])

    assert summary["thresholds"]["tau_05"] == EXPECTED_THRESHOLDS["tau_05"]
    assert (summary["thresholds"]["tau_2_gbdt"]
            == EXPECTED_THRESHOLDS["tau_2_gbdt"])
    assert (summary["thresholds"]["tau_2_mlp"]
            == EXPECTED_THRESHOLDS["tau_2_mlp"])
    assert summary["thresholds"]["source"] == EXPORTED_HEADER

    latency = _load_repo_json(expected_provenance[0])
    lat_scope = summary["scope"]["latency"]
    assert lat_scope["platform"] == latency["environment"]["platform"]
    assert lat_scope["release"] == latency["environment"]["release"]
    assert lat_scope["kernel"] == latency["environment"]["release"]
    assert lat_scope["honesty"] == latency["environment"]["honesty"]
    assert lat_scope["harness_sha256"] == (
        latency["environment"]["harness_sha256"])
    assert lat_scope["xdp_obj_sha256"] == latency["environment"]["xdp_sha256"]
    assert lat_scope["tc_obj_sha256"] == latency["environment"]["tc_sha256"]
    assert lat_scope["units"] == latency["method"]["units"]
    assert lat_scope["trials"] == latency["method"]["trials"]
    assert lat_scope["repeat"] == latency["method"]["repeat"]

    assert summary["latency_10trial"]["command"] == latency["command"]
    assert summary["latency_10trial"]["method"] == latency["method"]
    assert summary["latency_10trial"]["stats"] == latency["stats"]

    t4 = _load_repo_json(expected_provenance[1])
    assert summary["t4_5trial"]["checks"] == t4["checks"]
    assert summary["t4_5trial"]["method"] == t4["method"]
    for key in ("bidir", "rx_only", "measured_difference"):
        assert summary["t4_5trial"]["stats"][key] == t4["stats"][key]

    live = _load_repo_json(expected_provenance[2])
    assert (summary["scope"]["netns_redteam"]["honesty"]
            == live["environment"]["honesty"])
    for key in ("r1", "r2", "r3", "r4", "r5", "r6", "r7", "t4",
                "tier1_clear_attack_views", "tier1_leaf_class_provenance",
                "shipped_thresholds"):
        assert summary["live_redteam"][key] == live[key], key

    verifier_text = (REPO_ROOT / expected_provenance[3]).read_text(
        encoding="utf-8")
    parsed_insns = [
        int(value) for _idx, value in sorted(
            (int(i), int(v)) for i, v in re.findall(
                r"program\[(\d+)\]:\s*verified insns=(\d+)", verifier_text))
    ]
    verifier = summary["verifier"]
    assert verifier["source"] == expected_provenance[3]
    assert [p["name"] for p in verifier["programs"]] == VERIFIER_PROGRAM_NAMES
    assert [p["verified_insns"] for p in verifier["programs"]] == parsed_insns
    assert [p["index"] for p in verifier["programs"]] == list(
        range(len(parsed_insns)))
    assert verifier["total_verified_insns"] == sum(parsed_insns)

    rescore = _load_repo_json(expected_provenance[4])
    assert summary["modern_scorecard"] == (
        rescore["table6_modern_scorecard"])
    assert summary["modern_scorecard"]["populated_scenarios"] == 22
    assert summary["eot_salt_aware"] == rescore["table7_eot_salt_aware"]
    headline = rescore["table4_flow_cascade_and_operating_curve"][
        "headline_cascade"]
    for key in ("flows", "f1", "fpr", "recall", "pr_auc"):
        assert summary["cascade_headline"][key] == headline[key], key

    full = _load_repo_json(expected_provenance[6])
    lodo_src = full["pillar2_public_lodo"]
    assert summary["lodo"]["n_folds"] == lodo_src["n_folds"] == 6
    for key in ("macro_roc_auc_teacher", "macro_roc_auc_tier0_5",
                "macro_pr_auc_teacher",
                "macro_recall_at_operating_point_teacher"):
        assert summary["lodo"][key] == lodo_src[key], key
    assert summary["lodo"]["folds"] == [
        lodo_src["folds"][name] for name in sorted(lodo_src["folds"])]


def test_receipts_quality_gates_and_rescore_headline_are_separate(receipts_payload):
    summary = receipts_payload
    full_rel = "docs/receipts/v2/phase4a2/phase2-full-run-eval.json"
    rescore_rel = "docs/receipts/v2/phase4c/phase2-errata-rescore.json"
    full = _load_repo_json(full_rel)
    rescore = _load_repo_json(rescore_rel)
    source_gate = full["quality_gates"]["gates"]["gate2_cascade_recall"]
    summary_gate = summary["quality_gates"]["gates"]["gate2_cascade_recall"]

    assert summary["quality_gates"]["source"] == full_rel
    assert summary_gate["source"] == full_rel
    for key in ("recall", "target", "verdict", "f1", "short_flow_recall",
                "tiers"):
        assert summary_gate[key] == source_gate[key], key
    assert summary_gate["recall"] == 0.61089
    assert summary_gate["target"] == 0.65
    assert summary_gate["verdict"] == "FAIL"
    assert summary_gate["gap"] == 0.03911
    assert summary_gate["gap"] == round(
        summary_gate["target"] - summary_gate["recall"], 6)

    headline = rescore["table4_flow_cascade_and_operating_curve"][
        "headline_cascade"]
    assert summary["cascade_headline"] == headline
    assert summary["cascade_headline"]["recall"] == 0.648641
    assert summary["cascade_headline_source"] == rescore_rel
    assert summary["cascade_headline"]["recall"] != summary_gate["recall"]


# ---------------------------------------------------------------------------
# Sample flows
# ---------------------------------------------------------------------------

def test_sample_flows_schema_and_oracle_metadata(samples_payload):
    samples = samples_payload
    assert samples["schema"] == "orthoguard-v2-web-sample-flows/1"
    assert samples["oracle"]["tool"] == ORACLE_TOOL
    assert samples["oracle"]["sha256"] == _sha256_file(
        REPO_ROOT / ORACLE_TOOL)
    assert "og_eval_v2" in samples["oracle"]["build"]
    assert samples["salts"] == [
        {"hex": "0x00000000", "u32": 0},
        {"hex": "0x3c6ef372", "u32": 1013904242},
    ]
    assert [flow["id"] for flow in samples["flows"]] == EXPECTED_SAMPLE_IDS

    for flow in samples["flows"]:
        assert flow["category"] in ("benign", "attack")
        assert flow["title"] and flow["description"] and flow["subtype"]
        assert re.fullmatch(r"[0-9a-f]{88}", flow["flow_key_hex"])
        key = flow["flow_key"]
        assert key["af"] == 4
        assert key["proto"] in (6, 17)
        rebuilt = b""
        for endpoint_key in ("endpoint_a", "endpoint_b"):
            endpoint = key[endpoint_key]
            assert len(endpoint["ip"]) == 4
            for word in endpoint["ip"]:
                rebuilt += struct.pack("<I", word)
            rebuilt += struct.pack("<HH", endpoint["port"], 0)
        rebuilt += struct.pack("<BBH", key["proto"], key["af"], 0)
        assert rebuilt.hex() == flow["flow_key_hex"]
        ep_a = key["endpoint_a"]
        ep_b = key["endpoint_b"]
        assert (tuple(ep_a["ip"]), ep_a["port"]) <= (
            tuple(ep_b["ip"]), ep_b["port"])

        plan = EXPECTED_SNAPSHOT_PLAN[flow["id"]]
        assert [(s["pkt_idx"], s["eval_stage"])
                for s in flow["snapshots"]] == plan
        for snap in flow["snapshots"]:
            assert len(snap["features"]) == 30
            assert all(isinstance(v, int) for v in snap["features"])


def test_sample_flows_salt_shift_and_key_verdicts(samples_payload):
    by_id = {flow["id"]: flow for flow in samples_payload["flows"]}

    # Tree-selection shift: the primary expert differs between the two
    # sample salts for every scenario.
    for flow in samples_payload["flows"]:
        for snap in flow["snapshots"]:
            primaries = {
                entry["primary_expert"]
                for entry in snap["oracle"]["gbdt_mtd_by_salt"].values()
            }
            assert len(primaries) == 2, flow["id"]

    cdn = by_id["benign_cdn_dns"]
    for snap in cdn["snapshots"]:
        for cascade in snap["oracle"]["cascade_by_salt"].values():
            assert cascade["gbdt"]["verdict"] == "XDP_PASS"
            assert cascade["mlp"]["verdict"] == "XDP_PASS"

    tunnel = by_id["dns_tunneling_attack"]
    final_tunnel = tunnel["snapshots"][-1]
    for salt_key, cascade in final_tunnel["oracle"][
            "cascade_by_salt"].items():
        assert cascade["gbdt"]["verdict"] == "XDP_DROP", salt_key
        assert (final_tunnel["oracle"]["gbdt_mtd_by_salt"][salt_key]
                ["verdict"] == "DROP")

    flood = by_id["high_rate_syn_udp_flood"]
    assert flood["snapshots"][0]["oracle"]["tier05"]["verdict"] == "DROP"

    bulk = by_id["sustained_bulk_exfiltration"]
    deep = bulk["snapshots"][-1]
    assert deep["oracle"]["tier1"]["leaf_class"] == 2
    assert deep["oracle"]["tier1"]["leaf_class_name"] == "CLEAR_ATTACK"
    for cascade in deep["oracle"]["cascade_by_salt"].values():
        assert cascade["gbdt"]["terminal_stage"] == "tier1"
        assert cascade["gbdt"]["verdict"] == "XDP_DROP"


def test_sample_flows_kernel_provenance_and_live_replay(samples_payload):
    thresholds = {
        "tau_05": EXPECTED_THRESHOLDS["tau_05"],
        "tau_2_gbdt": EXPECTED_THRESHOLDS["tau_2_gbdt"],
        "tau_2_mlp": EXPECTED_THRESHOLDS["tau_2_mlp"],
    }
    salt_hexes = [entry["hex"] for entry in samples_payload["salts"]]

    def dispatch_for(snap):
        features = snap["features"]
        pkt_idx = snap["pkt_idx"]
        has_meta = any(features[i] != 0 for i in (21, 22, 23))
        if pkt_idx == 1 and has_meta:
            return "early_pkt1"
        if pkt_idx == 3:
            return "early_pkt3"
        if pkt_idx == 6:
            return "window_first"
        if pkt_idx > 6 and (pkt_idx - 6) % 32 == 0:
            return "window_periodic"
        return "none_unevaluated"

    by_id = {flow["id"]: flow for flow in samples_payload["flows"]}
    for flow in samples_payload["flows"]:
        for snap in flow["snapshots"]:
            dispatch = dispatch_for(snap)
            assert snap["kernel_dispatch_stage"] == dispatch
            assert snap["is_live_kernel_eval_point"] is (
                dispatch != "none_unevaluated")
            assert snap["offline_short_flow_flush"] is (
                snap["pkt_idx"] == 2 and snap["eval_stage"] == 2)
            live = snap["oracle"]["kernel_live_by_salt"]
            assert sorted(live.keys()) == sorted(salt_hexes)
            for salt_hex in salt_hexes:
                for slot in ("gbdt", "mlp"):
                    entry = live[salt_hex][slot]
                    assert entry["dispatch_stage"] == dispatch
                    assert entry["pkt_idx"] == snap["pkt_idx"]
                    assert entry["is_live_kernel_eval_point"] is (
                        dispatch != "none_unevaluated")
                    assert entry["offline_short_flow_flush"] is (
                        snap["pkt_idx"] == 2 and snap["eval_stage"] == 2)
                    assert entry["reached"] == {
                        key: (key in entry["stages_executed"])
                        for key in ("tier05", "tier1", "tier2_gbdt",
                                    "tier2_mlp")
                    }
                    if snap["pkt_idx"] in (1, 2, 3):
                        assert entry["reached"]["tier2_gbdt"] is False
                        assert entry["reached"]["tier2_mlp"] is False
                        assert entry["terminal_stage"] not in (
                            "tier2_gbdt", "tier2_mlp")

    # Independent chronological stateful replay from the C-oracle scores.
    for flow in samples_payload["flows"]:
        for salt_hex in salt_hexes:
            for slot in ("gbdt", "mlp"):
                state = "NONE"
                for snap in flow["snapshots"]:
                    oracle = snap["oracle"]
                    live = oracle["kernel_live_by_salt"][salt_hex][slot]
                    dispatch = dispatch_for(snap)
                    periodic = (snap["pkt_idx"] > 6
                                and (snap["pkt_idx"] - 6) % 32 == 0)
                    prior = state
                    reached = {key: False for key in (
                        "tier05", "tier1", "tier2_gbdt", "tier2_mlp")}
                    stages = []
                    t2_score = None
                    t2_verdict = None
                    if prior == "BLOCK":
                        verdict, terminal, state = (
                            "XDP_DROP", "entry_cached_drop", "BLOCK")
                    elif prior == "CLEAR_BENIGN" and not periodic:
                        verdict, terminal, state = (
                            "XDP_PASS", "entry_cached_pass", "CLEAR_BENIGN")
                    elif dispatch == "none_unevaluated":
                        verdict, terminal = (
                            "XDP_PASS", "entry_unevaluated_pass")
                    elif dispatch in ("early_pkt1", "early_pkt3"):
                        reached["tier05"] = True
                        stages.append("tier05")
                        if oracle["tier05"]["score"] > thresholds["tau_05"]:
                            verdict, terminal, state = (
                                "XDP_DROP", "tier05", "BLOCK")
                        else:
                            verdict, terminal = "XDP_PASS", "tier05"
                    else:
                        reached["tier1"] = True
                        stages.append("tier1")
                        leaf = oracle["tier1"]["leaf_class"]
                        if leaf == 2:
                            verdict, terminal, state = (
                                "XDP_DROP", "tier1", "BLOCK")
                        elif leaf == 1:
                            verdict, terminal, state = (
                                "XDP_PASS", "tier1", "CLEAR_BENIGN")
                        else:
                            terminal = (
                                "tier2_gbdt" if slot == "gbdt"
                                else "tier2_mlp")
                            reached[terminal] = True
                            stages.append(terminal)
                            if slot == "gbdt":
                                t2_score = oracle["gbdt_mtd_by_salt"][
                                    salt_hex]["score"]
                                t2_verdict = oracle["gbdt_mtd_by_salt"][
                                    salt_hex]["verdict"]
                            else:
                                t2_score = oracle["tiny_mlp_int8"]["score"]
                                t2_verdict = oracle["tiny_mlp_int8"]["verdict"]
                            if t2_verdict == "DROP":
                                verdict, state = "XDP_DROP", "BLOCK"
                            else:
                                verdict = "XDP_PASS"
                    assert live["verdict"] == verdict
                    assert live["terminal_stage"] == terminal
                    assert live["stages_executed"] == stages
                    assert live["reached"] == reached
                    assert live["flow_verdict_before"] == prior
                    assert live["flow_verdict_after"] == state
                    assert live["tier2_score"] == t2_score
                    assert live["tier2_verdict"] == t2_verdict

    # Key known snapshots from the W5/W6 truth table.
    dns = by_id["dns_tunneling_attack"]
    assert dns["snapshots"][0]["oracle"]["kernel_live_by_salt"][
        "0x00000000"]["gbdt"]["terminal_stage"] == "tier05"
    assert dns["snapshots"][1]["oracle"]["kernel_live_by_salt"][
        "0x00000000"]["gbdt"]["terminal_stage"] == "entry_cached_drop"
    flood = by_id["high_rate_syn_udp_flood"]
    flood_entry = flood["snapshots"][0]["oracle"]["kernel_live_by_salt"][
        "0x00000000"]["gbdt"]
    assert flood_entry["verdict"] == "XDP_PASS"
    assert flood_entry["terminal_stage"] == "entry_unevaluated_pass"
    assert flood_entry["offline_short_flow_flush"] is True
    keepalive = by_id["benign_http_keepalive"]
    assert keepalive["snapshots"][0]["oracle"]["kernel_live_by_salt"][
        "0x00000000"]["gbdt"]["stages_executed"] == ["tier05"]
    assert keepalive["snapshots"][1]["oracle"]["kernel_live_by_salt"][
        "0x00000000"]["gbdt"]["terminal_stage"] == "tier2_gbdt"
    exfil = by_id["sustained_bulk_exfiltration"]
    assert exfil["snapshots"][1]["oracle"]["kernel_live_by_salt"][
        "0x00000000"]["gbdt"]["terminal_stage"] == "tier1"


def test_sample_scores_match_bundle_oracle(models_payload, samples_payload):
    bundle = models_payload
    salts = samples_payload["salts"]
    for flow in samples_payload["flows"]:
        for snap in flow["snapshots"]:
            oracle = snap["oracle"]
            _assert_row_matches_bundle(
                bundle, snap["features"], flow["flow_key_hex"], salts,
                oracle["tier05"], oracle["tier1"], oracle["tiny_mlp_int8"],
                oracle["gbdt_mtd_by_salt"], oracle["cascade_by_salt"],
                expect_mlp_trace=False)


# ---------------------------------------------------------------------------
# Parity vectors
# ---------------------------------------------------------------------------

def test_parity_vectors_schema_and_coverage(parity_payload):
    parity = parity_payload
    assert parity["schema"] == "orthoguard-v2-web-parity-vectors/1"
    assert parity["oracle"]["tool"] == ORACLE_TOOL
    assert parity["oracle"]["sha256"] == _sha256_file(
        REPO_ROOT / ORACLE_TOOL)
    assert parity["salts"] == EXPECTED_PARITY_SALTS
    assert parity["count"] == 500
    assert len(parity["vectors"]) == 500
    assert [v["id"] for v in parity["vectors"]] == [
        "v{:04d}".format(i) for i in range(500)]

    tier1_counts = Counter()
    gbdt_verdicts = Counter()
    mlp_verdicts = Counter()
    gbdt_terminals = Counter()
    mlp_terminals = Counter()
    category_counts = Counter()
    tier05_exact = 0
    gbdt_exact_entries = 0
    gbdt_exact_vectors = 0
    mlp_exact = 0
    near_window = parity["coverage"]["threshold_near_window"]
    tier05_near = 0
    gbdt_near_entries = 0
    gbdt_near_vectors = 0
    mlp_near = 0
    zero_count = 0
    negative_count = 0
    int32_max_count = 0
    near_min_count = 0

    for vector in parity["vectors"]:
        features = vector["features"]
        assert len(features) == 30
        assert all(isinstance(v, int) and not isinstance(v, bool)
                   for v in features)
        assert all(-2147483647 <= v <= 2147483647 for v in features)
        assert re.fullmatch(r"[0-9a-f]{88}", vector["flow_key_hex"])
        expected = vector["expected"]
        tier1_counts[expected["tier1"]["leaf_class"]] += 1
        category_counts[vector["category"]] += 1

        mlp = expected["tiny_mlp_int8"]
        assert len(mlp["quantized_input"]) == 30
        assert all(-127 <= q <= 127 for q in mlp["quantized_input"])
        assert [len(h) for h in mlp["hidden_activations"]] == [16, 8]

        if expected["tier05"]["score"] == -2965:
            tier05_exact += 1
        if abs(expected["tier05"]["score"] - (-2965)) <= near_window:
            tier05_near += 1
        if mlp["score"] == 599:
            mlp_exact += 1
        if abs(mlp["score"] - 599) <= near_window:
            mlp_near += 1

        vector_gbdt_exact = False
        vector_gbdt_near = False
        assert set(expected["gbdt_mtd_by_salt"]) == {
            s["hex"] for s in EXPECTED_PARITY_SALTS}
        assert set(expected["cascade_by_salt"]) == {
            s["hex"] for s in EXPECTED_PARITY_SALTS}
        for salt_hex, entry in expected["gbdt_mtd_by_salt"].items():
            if entry["score"] == 558:
                gbdt_exact_entries += 1
                vector_gbdt_exact = True
            if abs(entry["score"] - 558) <= near_window:
                gbdt_near_entries += 1
                vector_gbdt_near = True
            cascade = expected["cascade_by_salt"][salt_hex]
            gbdt_verdicts[cascade["gbdt"]["verdict"]] += 1
            mlp_verdicts[cascade["mlp"]["verdict"]] += 1
            gbdt_terminals[cascade["gbdt"]["terminal_stage"]] += 1
            mlp_terminals[cascade["mlp"]["terminal_stage"]] += 1
        if vector_gbdt_exact:
            gbdt_exact_vectors += 1
        if vector_gbdt_near:
            gbdt_near_vectors += 1

        for value in features:
            if value == 0:
                zero_count += 1
            if value < 0:
                negative_count += 1
            if value == 2147483647:
                int32_max_count += 1
            if value == -2147483647:
                near_min_count += 1

    coverage = parity["coverage"]
    assert set(tier1_counts) == {0, 1, 2}
    assert coverage["tier1_leaf_class_present"] == [0, 1, 2]
    assert coverage["tier1_leaf_class_counts"] == {
        str(code): tier1_counts.get(code, 0) for code in (0, 1, 2)}
    assert coverage["cascade_gbdt_verdict_counts"] == {
        "XDP_DROP": gbdt_verdicts.get("XDP_DROP", 0),
        "XDP_PASS": gbdt_verdicts.get("XDP_PASS", 0)}
    assert coverage["cascade_mlp_verdict_counts"] == {
        "XDP_DROP": mlp_verdicts.get("XDP_DROP", 0),
        "XDP_PASS": mlp_verdicts.get("XDP_PASS", 0)}
    assert gbdt_verdicts["XDP_DROP"] > 0 and gbdt_verdicts["XDP_PASS"] > 0
    assert mlp_verdicts["XDP_DROP"] > 0 and mlp_verdicts["XDP_PASS"] > 0
    assert coverage["cascade_terminal_stage_counts_gbdt"] == {
        stage: gbdt_terminals.get(stage, 0)
        for stage in ("tier05", "tier1", "tier2_gbdt")}
    assert coverage["cascade_terminal_stage_counts_mlp"] == {
        stage: mlp_terminals.get(stage, 0)
        for stage in ("tier05", "tier1", "tier2_mlp")}
    assert coverage["threshold_exact"] == {
        "tier05_exact_vectors": tier05_exact,
        "gbdt_exact_entries": gbdt_exact_entries,
        "gbdt_exact_vectors": gbdt_exact_vectors,
        "mlp_exact_vectors": mlp_exact,
    }
    assert tier05_exact >= 1
    assert gbdt_exact_entries >= 1
    assert mlp_exact >= 1
    assert coverage["threshold_near"] == {
        "tier05_near_vectors": tier05_near,
        "gbdt_near_entries": gbdt_near_entries,
        "gbdt_near_vectors": gbdt_near_vectors,
        "mlp_near_vectors": mlp_near,
    }
    assert tier05_near >= 1 and gbdt_near_entries >= 1 and mlp_near >= 1
    assert coverage["feature_values"] == {
        "zero_count": zero_count,
        "negative_count": negative_count,
        "int32_max_count": int32_max_count,
        "near_int32_min_count": near_min_count,
    }
    assert zero_count > 0
    assert negative_count > 0
    assert int32_max_count > 0
    assert near_min_count > 0
    assert coverage["category_counts"] == dict(
        sorted(category_counts.items()))


def test_parity_scores_match_bundle_oracle(models_payload, parity_payload):
    bundle = models_payload
    salts = parity_payload["salts"]
    for vector in parity_payload["vectors"]:
        expected = vector["expected"]
        _assert_row_matches_bundle(
            bundle, vector["features"], vector["flow_key_hex"], salts,
            expected["tier05"], expected["tier1"],
            expected["tiny_mlp_int8"], expected["gbdt_mtd_by_salt"],
            expected["cascade_by_salt"], expect_mlp_trace=True)
