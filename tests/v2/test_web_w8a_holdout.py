"""W8A held-out replay tests for the v2 web holdout artifact.

Non-destructive: the exporter is regenerated into pytest temp
directories and the repository is only read.  The committed
``web/public/data/holdout_replay.json`` must be byte-identical to two
independent regenerations (canonical ``indent=2``/``sort_keys``
formatting, <= 286720 bytes), carry the exact schema/ABI/provenance/
summary/salts/families contract, contain no parity-fixture leakage,
recompute kernel dispatch and single-packet salt-0 live verdicts from
first principles, match the self-contained seed module field-for-field,
tag exactly the 12 SAMPLE_SCENARIOS feature-vector overlaps via
provenance ``sample_ids``, and pass the W3 auditor's strict holdout
validation (which must reject mutated payloads).
"""

import copy
import importlib.util
import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPORTER_PATH = REPO_ROOT / "scripts" / "v2_export_web_bundle.py"
SEED_PATH = REPO_ROOT / "scripts" / "v2_holdout_seed.py"
AUDITOR_PATH = REPO_ROOT / "scripts" / "v2_web_audit.py"
ABI_HASH_HEADER = REPO_ROOT / "common" / "og_abi_v2_hash.h"
MODELS_BUNDLE_REL = Path("web/public/data/models_v2_bundle.json")
HOLDOUT_REL = Path("web/public/data/holdout_replay.json")
COMMITTED_HOLDOUT = REPO_ROOT / HOLDOUT_REL

HOLDOUT_SCHEMA = "orthoguard-v2-web-holdout-replay/1"
MAX_HOLDOUT_BYTES = 286720
EXPECTED_SALTS = [
    {"hex": "0x00000000", "u32": 0x00000000},
    {"hex": "0x3c6ef372", "u32": 0x3C6EF372},
    {"hex": "0xdeadbeef", "u32": 0xDEADBEEF},
    {"hex": "0xffffffff", "u32": 0xFFFFFFFF},
]
EXPECTED_FAMILY_IDS = {
    "benign": 0,
    "availability_dos": 1,
    "confidentiality_exfil_c2": 2,
    "integrity_scan_abuse": 3,
}
EXPECTED_TOP_KEYS = {
    "schema", "abi_sha256", "provenance", "thresholds", "salts",
    "families", "summary", "samples",
}
EXPECTED_SAMPLE_KEYS = {
    "id", "family", "subtype", "ground_truth", "pkt_idx", "eval_stage",
    "kernel_dispatch_stage", "is_live_kernel_eval_point",
    "flow_key_hex", "features", "oracle",
}
EXPECTED_ORACLE_KEYS = {
    "tier05_score", "tier1_leaf_class", "tier1_leaf_index", "mlp_score",
    "gbdt_score_by_salt", "offline_verdict_gbdt_by_salt",
    "offline_verdict_mlp", "live_verdict_gbdt_s0",
    "live_terminal_gbdt_s0",
}
PARITY_MARKERS = (
    "parity_vectors_500",
    "orthoguard-v2-web-parity-vectors",
    "orthoguard-v2-web-parity-vectors/1",
    "threshold_tier05_exact",
    "threshold_gbdt_exact",
    "threshold_mlp_exact",
    "v0000",
)


def _load_module(name, path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_exporter():
    return _load_module("v2_export_web_bundle_under_test_w8a",
                        EXPORTER_PATH)


def _load_seed():
    return _load_module("v2_holdout_seed_under_test_w8a", SEED_PATH)


def _load_auditor():
    return _load_module("v2_web_audit_under_test_w8a", AUDITOR_PATH)


EXPORTER = _load_exporter()
SEED = _load_seed()


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _sha_declared():
    text = ABI_HASH_HEADER.read_text(encoding="utf-8")
    match = re.search(r'OG_ABI_V2_SHA256\s+"([0-9a-fA-F]+)"', text)
    assert match, "OG_ABI_V2_SHA256 not found in abi hash header"
    return match.group(1).lower()


def _models_bundle():
    return json.loads(
        (REPO_ROOT / MODELS_BUNDLE_REL).read_text(encoding="utf-8"))


def _dispatch_for(sample):
    features = sample["features"]
    pkt_idx = sample["pkt_idx"]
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


def _expected_live(sample, thresholds):
    dispatch = sample["kernel_dispatch_stage"]
    oracle = sample["oracle"]
    gbdt_s0 = int(oracle["gbdt_score_by_salt"].split(",")[0])
    if dispatch == "none_unevaluated":
        return "XDP_PASS", "entry_unevaluated_pass"
    if dispatch in ("early_pkt1", "early_pkt3"):
        verdict = ("XDP_DROP" if oracle["tier05_score"] > thresholds["tau_05"]
                   else "XDP_PASS")
        return verdict, "tier05"
    leaf = oracle["tier1_leaf_class"]
    if leaf == 2:
        return "XDP_DROP", "tier1"
    if leaf == 1:
        return "XDP_PASS", "tier1"
    verdict = ("XDP_DROP" if gbdt_s0 > thresholds["tau_2_gbdt"]
               else "XDP_PASS")
    return verdict, "tier2_gbdt"


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    if shutil.which("gcc") is None and shutil.which("cc") is None:
        pytest.skip("gcc/cc unavailable: exporter C oracle cannot be built")
    if not COMMITTED_HOLDOUT.is_file():
        pytest.skip(
            "committed holdout_replay.json not generated yet; run "
            "python3 scripts/v2_export_web_bundle.py")
    roots = []
    raws = []
    payloads = []
    for label in ("first", "second"):
        out_root = tmp_path_factory.mktemp("og_w8a_generated_" + label)
        EXPORTER.build_all(REPO_ROOT, out_root)
        raw = (out_root / HOLDOUT_REL).read_bytes()
        roots.append(out_root)
        raws.append(raw)
        payloads.append(json.loads(raw.decode("utf-8")))
    return {
        "roots": roots,
        "raw_first": raws[0],
        "raw_second": raws[1],
        "payload_first": payloads[0],
        "payload_second": payloads[1],
        "committed_raw": COMMITTED_HOLDOUT.read_bytes(),
    }


@pytest.fixture(scope="module")
def holdout_payload(generated):
    return generated["payload_first"]


# ---------------------------------------------------------------------------
# Determinism / committed bytes / formatting / size
# ---------------------------------------------------------------------------

def test_holdout_deterministic_committed_and_canonical(generated):
    assert generated["raw_first"] == generated["raw_second"]
    assert generated["raw_first"] == generated["committed_raw"]
    assert generated["payload_first"] == generated["payload_second"]
    assert generated["payload_first"] == json.loads(
        generated["committed_raw"].decode("utf-8"))
    for raw in (generated["raw_first"], generated["raw_second"],
                generated["committed_raw"]):
        assert len(raw) <= MAX_HOLDOUT_BYTES, len(raw)
        text = raw.decode("utf-8")
        assert text.endswith("\n")
        assert not text.endswith("\n\n")
        parsed = json.loads(text)
        assert text == json.dumps(parsed, indent=2, sort_keys=True) + "\n"


# ---------------------------------------------------------------------------
# Schema / ABI / thresholds / salts / summary
# ---------------------------------------------------------------------------

def test_holdout_schema_abi_thresholds_salts_summary(holdout_payload):
    payload = holdout_payload
    assert set(payload) == EXPECTED_TOP_KEYS
    assert payload["schema"] == HOLDOUT_SCHEMA

    models = _models_bundle()
    assert payload["abi_sha256"] == models["source"]["abi_sha256"]
    assert payload["abi_sha256"] == _sha_declared()
    assert payload["thresholds"] == models["thresholds"]
    assert set(payload["thresholds"]) == {
        "tau_05", "tau_2_gbdt", "tau_2_mlp"}

    assert payload["salts"] == EXPECTED_SALTS

    samples = payload["samples"]
    assert len(samples) == 240
    n_benign = sum(1 for s in samples if s["ground_truth"] == 0)
    n_attack = sum(1 for s in samples if s["ground_truth"] == 1)
    assert n_benign > 0 and n_attack > 0
    assert n_benign + n_attack == 240
    assert payload["summary"] == {
        "n_samples": 240,
        "n_benign": n_benign,
        "n_attack": n_attack,
        "n_live_kernel_eval_points": sum(
            1 for s in samples if s["is_live_kernel_eval_point"]),
        "n_overlap_with_sample_scenarios": 12,
    }
    assert payload["summary"]["n_live_kernel_eval_points"] == 187
    provenance = payload["provenance"]
    assert payload["summary"]["n_samples"] == provenance["n_samples"] == 240
    assert payload["summary"]["n_benign"] == provenance["n_benign"] == n_benign
    assert payload["summary"]["n_attack"] == provenance["n_attack"] == n_attack


# ---------------------------------------------------------------------------
# Provenance contract
# ---------------------------------------------------------------------------

def test_holdout_provenance(holdout_payload):
    provenance = holdout_payload["provenance"]
    for key in (
            "source_files", "source_files_sha256", "dataset", "split",
            "stratification_seed", "n_samples", "n_benign", "n_attack",
            "family_counts", "subtype_counts", "dispatch_stage_counts",
            "overlap_with_sample_scenarios", "field_encoding",
            "scope_note", "selection_method"):
        assert key in provenance, key

    assert provenance["dataset"] == "og_modern_cia"
    assert provenance["split"] == "heldout_eval"
    assert provenance["stratification_seed"] == 20261229
    assert provenance["n_samples"] == 240
    assert provenance["n_benign"] == 72
    assert provenance["n_attack"] == 168

    scope_note = provenance["scope_note"]
    assert isinstance(scope_note, str) and scope_note.strip()
    assert "Stratified" in scope_note
    assert "NOT the full" in scope_note
    assert "not a uniform random sample" in scope_note
    assert isinstance(provenance["selection_method"], str)
    assert provenance["selection_method"].strip()
    assert "random.Random(20261229)" in provenance["selection_method"]
    assert isinstance(provenance["field_encoding"], str)
    assert provenance["field_encoding"].strip()
    assert "comma-separated" in provenance["field_encoding"]
    assert "salts[]" in provenance["field_encoding"]

    assert re.fullmatch(r"[0-9a-f]{64}",
                        provenance["source_files_sha256"])
    source_files = provenance["source_files"]
    assert isinstance(source_files, list) and len(source_files) == 20
    for entry in source_files:
        assert isinstance(entry, dict), entry
        for key in ("name", "sha256", "rows_total", "rows_selected"):
            assert key in entry, (key, entry)
        assert isinstance(entry["name"], str) and entry["name"].strip()
        assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), entry
        assert _is_int(entry["rows_total"]) and entry["rows_total"] > 0
        assert _is_int(entry["rows_selected"]) and entry["rows_selected"] > 0
    assert sum(e["rows_selected"] for e in source_files) == 240

    overlap = provenance["overlap_with_sample_scenarios"]
    assert isinstance(overlap, dict)
    assert overlap["n_rows"] == 12
    assert overlap["sample_ids"] == [
        "h{:03d}".format(i) for i in range(36, 48)]
    assert overlap["subtypes"] == ["modern_atk_fast_portscan"]

    samples = holdout_payload["samples"]
    assert provenance["family_counts"] == dict(
        Counter(s["family"] for s in samples))
    assert provenance["subtype_counts"] == dict(
        Counter(s["subtype"] for s in samples))
    assert provenance["dispatch_stage_counts"] == dict(
        Counter(s["kernel_dispatch_stage"] for s in samples))

    subtype_counts = Counter(s["subtype"] for s in samples)
    assert len(subtype_counts) == 20
    assert set(subtype_counts.values()) == {12}
    assert set(s["family"] for s in samples) == set(EXPECTED_FAMILY_IDS)
    assert set(holdout_payload["families"]) == set(EXPECTED_FAMILY_IDS)


# ---------------------------------------------------------------------------
# Zero parity leakage
# ---------------------------------------------------------------------------

def test_holdout_zero_parity_leakage(generated):
    markers = list(PARITY_MARKERS)
    auditor = _load_auditor()
    for marker in getattr(auditor, "FIXTURE_MARKERS", ()):
        if marker not in markers:
            markers.append(marker)
    for raw in (generated["raw_first"], generated["committed_raw"]):
        text = raw.decode("utf-8")
        for marker in markers:
            assert marker not in text, marker


# ---------------------------------------------------------------------------
# Kernel dispatch recomputation
# ---------------------------------------------------------------------------

def test_holdout_dispatch_recomputation(holdout_payload):
    samples = holdout_payload["samples"]
    counts = Counter()
    for sample in samples:
        dispatch = _dispatch_for(sample)
        counts[dispatch] += 1
        assert sample["kernel_dispatch_stage"] == dispatch, sample["id"]
        assert isinstance(sample["is_live_kernel_eval_point"], bool)
        assert sample["is_live_kernel_eval_point"] is (
            dispatch != "none_unevaluated"), sample["id"]
    assert set(counts) == {
        "none_unevaluated", "early_pkt1", "early_pkt3",
        "window_first", "window_periodic"}
    assert counts == Counter(
        holdout_payload["provenance"]["dispatch_stage_counts"])
    live_count = sum(v for k, v in counts.items()
                     if k != "none_unevaluated")
    assert live_count == 187
    assert holdout_payload["summary"][
        "n_live_kernel_eval_points"] == live_count


# ---------------------------------------------------------------------------
# Samples and oracle (independent recomputation from bundle thresholds)
# ---------------------------------------------------------------------------

def test_holdout_samples_and_oracle(holdout_payload):
    payload = holdout_payload
    thresholds = payload["thresholds"]
    tau_gbdt = thresholds["tau_2_gbdt"]
    tau_mlp = thresholds["tau_2_mlp"]
    families = payload["families"]
    samples = payload["samples"]

    assert [s["id"] for s in samples] == [
        "h{:03d}".format(i) for i in range(240)]

    for slug, family_id in EXPECTED_FAMILY_IDS.items():
        members = [s for s in samples if s["family"] == slug]
        assert families[slug] == {
            "id": family_id,
            "n_samples": len(members),
            "n_benign": sum(1 for s in members if s["ground_truth"] == 0),
            "n_attack": sum(1 for s in members if s["ground_truth"] == 1),
        }

    for sample in samples:
        sid = sample["id"]
        assert set(sample) == EXPECTED_SAMPLE_KEYS, sid
        assert "overlap_with_sample_scenarios" not in sample, sid
        assert sample["family"] in families, sid
        assert families[sample["family"]]["id"] == (
            EXPECTED_FAMILY_IDS[sample["family"]]), sid
        assert isinstance(sample["subtype"], str) and sample["subtype"]
        assert _is_int(sample["ground_truth"])
        assert sample["ground_truth"] in (0, 1), sid
        assert _is_int(sample["pkt_idx"]) and sample["pkt_idx"] >= 1, sid
        assert _is_int(sample["eval_stage"])
        assert sample["eval_stage"] in (1, 2, 3, 4), sid
        assert re.fullmatch(r"[0-9a-f]{88}", sample["flow_key_hex"]), sid

        features = sample["features"]
        assert isinstance(features, list) and len(features) == 30, sid
        for value in features:
            assert _is_int(value), (sid, value)
            assert -2147483648 <= value <= 2147483647, (sid, value)

        oracle = sample["oracle"]
        assert set(oracle) == EXPECTED_ORACLE_KEYS, sid
        for key in ("tier05_score", "tier1_leaf_index", "mlp_score"):
            assert _is_int(oracle[key]), (sid, key)
        assert oracle["tier1_leaf_index"] >= 0, sid
        assert _is_int(oracle["tier1_leaf_class"])
        assert oracle["tier1_leaf_class"] in (0, 1, 2), sid

        gbdt_raw = oracle["gbdt_score_by_salt"]
        assert isinstance(gbdt_raw, str), sid
        gbdt_parts = gbdt_raw.split(",")
        assert len(gbdt_parts) == 4, sid
        for part in gbdt_parts:
            assert re.fullmatch(r"-?\d+", part), (sid, part)
        gbdt_scores = [int(part) for part in gbdt_parts]
        assert ",".join(str(v) for v in gbdt_scores) == gbdt_raw, sid

        offline_raw = oracle["offline_verdict_gbdt_by_salt"]
        assert isinstance(offline_raw, str), sid
        offline_parts = offline_raw.split(",")
        assert len(offline_parts) == 4, sid
        for part, score in zip(offline_parts, gbdt_scores):
            assert part in ("PASS", "DROP"), (sid, part)
            expected = "DROP" if score > tau_gbdt else "PASS"
            assert part == expected, (sid, part, score)

        assert oracle["offline_verdict_mlp"] == (
            "DROP" if oracle["mlp_score"] > tau_mlp else "PASS"), sid

        live_verdict, live_terminal = _expected_live(sample, thresholds)
        assert oracle["live_verdict_gbdt_s0"] == live_verdict, sid
        assert oracle["live_terminal_gbdt_s0"] == live_terminal, sid


# ---------------------------------------------------------------------------
# Overlap tagging vs SAMPLE_SCENARIOS feature vectors
# ---------------------------------------------------------------------------

def test_holdout_overlap_scenario_vectors(holdout_payload):
    sample_vectors = set()
    for scenario in EXPORTER.SAMPLE_SCENARIOS:
        for snap in scenario["snapshots"]:
            sample_vectors.add(tuple(snap["features"]))
    matched = [
        s["id"] for s in holdout_payload["samples"]
        if tuple(s["features"]) in sample_vectors]
    sample_ids = holdout_payload["provenance"][
        "overlap_with_sample_scenarios"]["sample_ids"]
    assert matched == sample_ids
    assert len(matched) == 12
    by_id = {s["id"]: s for s in holdout_payload["samples"]}
    for sid in sample_ids:
        assert by_id[sid]["subtype"] == "modern_atk_fast_portscan", sid
    others = [s for s in holdout_payload["samples"]
              if s["id"] not in set(sample_ids)]
    assert len(others) == 228
    for sample in others:
        assert tuple(sample["features"]) not in sample_vectors, sample["id"]


# ---------------------------------------------------------------------------
# Seed module parity
# ---------------------------------------------------------------------------

def test_holdout_seed_module_parity(holdout_payload):
    assert tuple(SEED.HOLDOUT_SALTS) == tuple(
        entry["u32"] for entry in holdout_payload["salts"])
    assert SEED.HOLDOUT_SALTS == (
        0x00000000, 0x3C6EF372, 0xDEADBEEF, 0xFFFFFFFF)
    assert SEED.HOLDOUT_PROVENANCE == holdout_payload["provenance"]
    assert len(SEED.HOLDOUT_ROWS) == 240

    seed_by_id = {}
    for row in SEED.HOLDOUT_ROWS:
        assert row["id"] not in seed_by_id, row["id"]
        seed_by_id[row["id"]] = row
    assert set(seed_by_id) == {
        s["id"] for s in holdout_payload["samples"]}

    for sample in holdout_payload["samples"]:
        row = seed_by_id[sample["id"]]
        assert row["features"] == sample["features"], sample["id"]
        assert row["flow_key_hex"] == sample["flow_key_hex"], sample["id"]
        assert row["ground_truth"] == sample["ground_truth"], sample["id"]
        assert row["subtype"] == sample["subtype"], sample["id"]
        assert row["pkt_idx"] == sample["pkt_idx"], sample["id"]
        assert row["eval_stage"] == sample["eval_stage"], sample["id"]
        assert row["family"] == sample["family"], sample["id"]
        assert row["dispatch_stage"] == sample["kernel_dispatch_stage"], (
            sample["id"])
        assert row["family_id"] == holdout_payload["families"][
            sample["family"]]["id"], sample["id"]


# ---------------------------------------------------------------------------
# Auditor integration
# ---------------------------------------------------------------------------

def test_holdout_audit_integration(holdout_payload, tmp_path):
    auditor = _load_auditor()
    payload = holdout_payload
    abi = payload["abi_sha256"]

    # Real committed artifacts in a synthetic dist pass check_dist with
    # zero failures and exactly the four expected dist/data JSONs.
    dist = tmp_path / "dist"
    (dist / "data").mkdir(parents=True)
    (dist / "assets").mkdir()
    (dist / "assets" / "app.js").write_text(
        "console.log('ok');\n", encoding="utf-8")
    expected_names = (
        "holdout_replay.json", "models_v2_bundle.json",
        "receipts_summary.json", "sample_flows.json")
    for name in expected_names:
        shutil.copyfile(REPO_ROOT / "web" / "public" / "data" / name,
                        dist / "data" / name)
    info, failures = auditor.check_dist(REPO_ROOT, dist)
    assert failures == [], failures
    assert not any("holdout" in failure for failure in failures)
    assert info["dist_data_jsons"] == sorted(expected_names)
    assert set(info["dist_data_jsons"]) == set(expected_names)
    assert auditor.holdout_replay_errors(
        payload, expected_abi_sha256=abi) == []

    def assert_rejected(label, mutate):
        mutated = copy.deepcopy(payload)
        mutate(mutated)
        errors = auditor.holdout_replay_errors(
            mutated, expected_abi_sha256=abi)
        assert errors, label
        assert "holdout" in "\n".join(errors), (label, errors)

    assert_rejected(
        "bad schema", lambda p: p.update(schema="orthoguard-v2-web-bad/1"))
    assert_rejected(
        "bad abi", lambda p: p.update(abi_sha256="0" * 64))
    assert_rejected(
        "summary n_samples mismatch",
        lambda p: p["summary"].update(n_samples=p["summary"]["n_samples"] + 1))
    assert_rejected(
        "features wrong length",
        lambda p: p["samples"][0].update(
            features=p["samples"][0]["features"][:-1]))
    assert_rejected(
        "feature bool",
        lambda p: p["samples"][0]["features"].__setitem__(0, True))
    assert_rejected(
        "gbdt score string wrong count",
        lambda p: p["samples"][0]["oracle"].update(
            gbdt_score_by_salt="1,2,3"))
    assert_rejected(
        "gbdt score string non-int",
        lambda p: p["samples"][0]["oracle"].update(
            gbdt_score_by_salt="1,a,3,4"))
    assert_rejected(
        "gbdt score dict (old encoding)",
        lambda p: p["samples"][0]["oracle"].update(
            gbdt_score_by_salt={"0x00000000": 0}))
    assert_rejected(
        "offline verdict bad verb",
        lambda p: p["samples"][0]["oracle"].update(
            offline_verdict_gbdt_by_salt="PASS,MAYBE,PASS,PASS"))
