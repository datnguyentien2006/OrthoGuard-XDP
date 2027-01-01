#!/usr/bin/env python3
"""W3 web-audit tests for ``scripts/v2_web_audit.py``.

pytest-compatible (functions named ``test_*``), also runnable directly:

    python -B tests/v2/test_web_w3_audit.py

The audit is read-only: frozen-file SHA-256 snapshots taken before and
after each run must be identical (0 frozen changes), with 0 numeric
drift and 0 lexical violations on the real tree.  Scanner clause
boundaries, copy.ts disclosures, synthetic ``--dist`` trees and numeric
drift detection (in a temporary copy of the audited tree) are exercised
without any build, testbed or git command.
"""
import hashlib
import importlib.util
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
AUDITOR = REPO / "scripts" / "v2_web_audit.py"
COPY_TS = REPO / "web" / "src" / "i18n" / "copy.ts"

FROZEN_RELS = (
    "common/og_models_v2_exported.h",
    "common/og_abi_v2.h",
    "common/og_features_v2.h",
    "common/og_abi_v2_hash.h",
    "web/public/data/receipts_summary.json",
    "web/public/data/models_v2_bundle.json",
    "web/public/data/sample_flows.json",
    "web/public/data/holdout_replay.json",
    "docs/receipts/v2/phase5/latency-10trial-stats.json",
    "docs/receipts/v2/phase5/t4-5trial-stats.json",
    "docs/receipts/v2/phase4c/live-redteam-metrics.json",
    "web/src/i18n/copy.ts",
)


def _run(*args, cwd=REPO):
    return subprocess.run(
        [sys.executable, "-B", str(AUDITOR), *args],
        cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=180)


def _load_auditor():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "v2_web_audit_under_test", str(AUDITOR))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assert_no_traceback(proc):
    assert "Traceback" not in proc.stdout, proc.stdout
    assert "Traceback" not in proc.stderr, proc.stderr


def _snapshot_frozen():
    snapshot = {}
    for rel in FROZEN_RELS:
        path = REPO / rel
        assert path.is_file(), rel
        snapshot[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snapshot


def test_web_w3_audit_passes_and_frozen_files_unchanged():
    before = _snapshot_frozen()

    proc = _run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    _assert_no_traceback(proc)
    out = proc.stdout
    for needle in (
            "numeric drift (0): []",
            "lexical violations (0): []",
            "disclosure failures (0): []",
            "dist failures (0): []",
            "failures: 0"):
        assert needle in out, (needle, out)
    assert out.rstrip().endswith("WEB_W3_AUDIT: PASS"), out
    assert _snapshot_frozen() == before

    jproc = _run("--json")
    assert jproc.returncode == 0, jproc.stdout + jproc.stderr
    _assert_no_traceback(jproc)
    data = json.loads(jproc.stdout)
    assert data["verdict"] == "PASS", data
    assert data["drift"] == [], data["drift"]
    assert data["drift_count"] == 0, data
    assert data["numeric_checks_failed"] == 0, data
    assert data["numeric_checks_passed"] > 0, data
    assert data["lexical_violations"] == [], data["lexical_violations"]
    assert data["lexical_violation_count"] == 0, data
    assert data["disclosure_failures"] == [], data["disclosure_failures"]
    assert data["disclosure_failure_count"] == 0, data
    assert data["dist_checked"] is False, data
    assert data["failures"] == [], data["failures"]
    assert data["scanned_file_count"] > 0, data
    assert "web/src/i18n/copy.ts" in data["files_scanned"], data
    assert data["frozen_hashes"] == before, data["frozen_hashes"]
    assert _snapshot_frozen() == before


def test_web_w3_audit_default_root_is_cwd_independent():
    with tempfile.TemporaryDirectory() as td:
        proc = _run("--json", cwd=Path(td))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "PASS", data
        assert Path(data["root"]).resolve() == REPO.resolve(), data["root"]


def test_lexical_scanner_negated_claims_pass():
    module = _load_auditor()
    passing = (
        "WSL2 Generic XDP + TC — not native NIC / no Mpps claim.",
        "WSL2 Generic XDP + TC — không phải native NIC / "
        "không tuyên bố Mpps (line-rate).",
        "This is not a native-NIC, line-rate, or Mpps claim.",
        "This is not a hardware claim, e.g. line-rate.",
        "No bulletproof, unbreakable, zero-day proof or silver bullet "
        "claim is made.",
    )
    for text in passing:
        violations = module.scan_lexical_text(text)
        assert violations == [], (text, violations)


def test_lexical_scanner_unnegated_claims_fail():
    module = _load_auditor()

    bad = module.scan_lexical_text(
        "bulletproof, unbreakable, zero-day proof, silver bullet at "
        "line-rate with Mpps on a native NIC.")
    joined = "\n".join(bad)
    for term in ("Mpps", "line-rate", "native NIC", "bulletproof",
                 "unbreakable", "zero-day proof", "silver bullet"):
        assert term in joined, (term, bad)

    # A negation in a neighbouring clause/sentence must not license a
    # later unnegated claim (clause-scoped, not file-scoped).
    clause_bad = module.scan_lexical_text(
        "No downsides; bulletproof at line-rate.")
    joined_clause = "\n".join(clause_bad)
    assert "bulletproof" in joined_clause, clause_bad
    assert "line-rate" in joined_clause, clause_bad

    sentence_bad = module.scan_lexical_text(
        "This is not a hardware claim. It is bulletproof.")
    assert "bulletproof" in "\n".join(sentence_bad), sentence_bad

    # A trailing negation must not license the claim: only a negation
    # *before* the banned term in the same clause counts.
    trailing_bad = module.scan_lexical_text(
        "It is bulletproof, no doubt.")
    assert "bulletproof" in "\n".join(trailing_bad), trailing_bad


def test_copy_disclosures_extracted_en_vi():
    module = _load_auditor()
    assert module.check_copy_disclosures(REPO) == []
    parsed = module.parse_copy_disclosures(
        COPY_TS.read_text(encoding="utf-8"))

    en = parsed["en"]
    assert "WSL2 Generic XDP + TC" in en["scopeNote"]
    assert "not native NIC" in en["scopeNote"]
    assert "no Mpps claim" in en["scopeNote"]
    assert "flow-level" in en["r1FlowVsPacketNote"]
    assert "packet-level" in en["r1FlowVsPacketNote"]
    assert "different denominators" in en["r1FlowVsPacketNote"]
    assert "timing-dependent" in en["t4TimingNote"]
    assert "non-deterministic" in en["t4TimingNote"]

    vi = parsed["vi"]
    assert "WSL2 Generic XDP + TC" in vi["scopeNote"]
    assert "không phải native NIC" in vi["scopeNote"]
    assert "không tuyên bố Mpps" in vi["scopeNote"]
    assert "theo flow" in vi["r1FlowVsPacketNote"]
    assert "theo gói" in vi["r1FlowVsPacketNote"]
    assert "mẫu số khác nhau" in vi["r1FlowVsPacketNote"]
    assert "phụ thuộc thời điểm" in vi["t4TimingNote"]
    assert "không xác định" in vi["t4TimingNote"]


def test_dist_checks_on_synthetic_tree():
    with tempfile.TemporaryDirectory() as td:
        dist = Path(td) / "dist"
        assets = dist / "assets"
        assets.mkdir(parents=True)
        (dist / "data").mkdir()
        js_path = assets / "app-abc123.js"
        js_path.write_bytes(b"console.log('ok');\n")
        for name in ("holdout_replay.json", "models_v2_bundle.json",
                     "receipts_summary.json", "sample_flows.json"):
            shutil.copyfile(REPO / "web" / "public" / "data" / name,
                            dist / "data" / name)

        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "PASS", data
        assert data["dist_checked"] is True, data
        assert data["dist_data_jsons"] == [
            "holdout_replay.json", "models_v2_bundle.json",
            "receipts_summary.json", "sample_flows.json"], data
        assert data["dist_js_file_count"] == 1, data
        assert 0 < data["gzipped_js_bytes"] <= 150 * 1024, data

        # Fixture marker leaking into shipped JS must fail.
        original_js = js_path.read_bytes()
        js_path.write_bytes(
            original_js + b"// parity_vectors_500 "
                          b"orthoguard-v2-web-parity-vectors/1\n")
        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert any("fixture marker" in item
                   for item in data["dist_failures"]), data["dist_failures"]
        js_path.write_bytes(original_js)

        # An extra JSON under dist/data must fail (exactly 4 required).
        (dist / "data" / "extra.json").write_text("{}\n", encoding="utf-8")
        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert any("dist/data JSONs" in item
                   for item in data["dist_failures"]), data["dist_failures"]
        (dist / "data" / "extra.json").unlink()

        # Oversized (incompressible) JS must fail the 150 kB gzip budget.
        (assets / "big.js").write_bytes(random.Random(7).randbytes(200_000))
        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert any("gzipped JS" in item
                   for item in data["dist_failures"]), data["dist_failures"]
        assert data["gzipped_js_bytes"] > 150 * 1024, data


def test_holdout_mutation_detected_in_synthetic_dist():
    with tempfile.TemporaryDirectory() as td:
        dist = Path(td) / "dist"
        assets = dist / "assets"
        assets.mkdir(parents=True)
        (dist / "data").mkdir()
        (assets / "app-abc123.js").write_bytes(b"console.log('ok');\n")
        for name in ("holdout_replay.json", "models_v2_bundle.json",
                     "receipts_summary.json", "sample_flows.json"):
            shutil.copyfile(REPO / "web" / "public" / "data" / name,
                            dist / "data" / name)

        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "PASS", data
        assert data["dist_failures"] == [], data["dist_failures"]
        assert data["dist_data_jsons"] == [
            "holdout_replay.json", "models_v2_bundle.json",
            "receipts_summary.json", "sample_flows.json"], data

        holdout_path = dist / "data" / "holdout_replay.json"
        original_holdout = holdout_path.read_bytes()

        # Bad holdout schema in the dist copy must fail as a holdout error.
        mutated = json.loads(original_holdout.decode("utf-8"))
        mutated["schema"] = "orthoguard-v2-web-holdout-replay/bad"
        holdout_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert "holdout" in "\n".join(data["dist_failures"]), data["dist_failures"]
        holdout_path.write_bytes(original_holdout)

        # Summary n_samples mismatch in the dist copy must also fail.
        mutated = json.loads(original_holdout.decode("utf-8"))
        mutated["summary"]["n_samples"] = mutated["summary"]["n_samples"] + 1
        holdout_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--dist", str(dist), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert "holdout" in "\n".join(data["dist_failures"]), data["dist_failures"]
        holdout_path.write_bytes(original_holdout)


def _copy_audit_tree(dst_root):
    for rel in FROZEN_RELS:
        if rel == "web/src/i18n/copy.ts":
            continue
        src = REPO / rel
        target = dst_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
    shutil.copytree(REPO / "web" / "src", dst_root / "web" / "src")
    receipts = json.loads(
        (REPO / "web" / "public" / "data" / "receipts_summary.json")
        .read_text(encoding="utf-8"))
    for entry in receipts["provenance"]:
        rel = entry["path"]
        target = dst_root / rel
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, target)
    # receiptManifestCaveats.ts cites this rescore by path; the auditor
    # parses its run.rows_loaded, so the temporary tree needs a copy.
    extra_rel = "docs/receipts/v2/phase4b3/phase2-errata-rescore.json"
    extra_target = dst_root / extra_rel
    if not extra_target.exists():
        extra_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / extra_rel, extra_target)


def test_numeric_drift_detected_in_temporary_copy():
    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td) / "repo"
        tmp_root.mkdir()
        _copy_audit_tree(tmp_root)

        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        _assert_no_traceback(proc)
        baseline = json.loads(proc.stdout)
        assert baseline["verdict"] == "PASS", baseline["failures"]
        assert baseline["drift_count"] == 0, baseline

        # Latency median drift in the summary copy.
        summary_path = tmp_root / "web" / "public" / "data" / \
            "receipts_summary.json"
        original_summary = summary_path.read_bytes()
        mutated = json.loads(original_summary.decode("utf-8"))
        mutated["latency_10trial"]["stats"]["tier1_to_t2_gbdt_mtd"][
            "median"] = 999.9
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "latency_10trial.stats" in "\n".join(data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # Exact ABI hash drift in the bundle copy.
        bundle_path = tmp_root / "web" / "public" / "data" / \
            "models_v2_bundle.json"
        original_bundle = bundle_path.read_bytes()
        mutated = json.loads(original_bundle.decode("utf-8"))
        mutated["source"]["abi_sha256"] = "0" * 64
        bundle_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "abi_sha256" in "\n".join(data["drift"]), data["drift"]
        bundle_path.write_bytes(original_bundle)

        # Verifier insns drift in the summary copy (parsed from the
        # harness receipt txt, including the total).
        mutated = json.loads(original_summary.decode("utf-8"))
        mutated["verifier"]["programs"][0]["verified_insns"] = (
            mutated["verifier"]["programs"][0]["verified_insns"] + 1)
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "verifier" in "\n".join(data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # EoT structure drift: a missing B4 block must fail.
        mutated = json.loads(original_summary.decode("utf-8"))
        del mutated["eot_salt_aware"]["B4"]
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "eot" in "\n".join(data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # EoT non-finite drift: a null required metric must fail.
        mutated = json.loads(original_summary.decode("utf-8"))
        mutated["eot_salt_aware"]["B2"]["models"]["og_v2_nomtd"][
            "roc_auc_adv"] = None
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "eot" in "\n".join(data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # LODO count drift: n_folds must equal len(folds).
        mutated = json.loads(original_summary.decode("utf-8"))
        mutated["lodo"]["n_folds"] = mutated["lodo"]["n_folds"] + 1
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "n_folds" in "\n".join(data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # Modern count drift: populated_scenarios must equal the
        # number of populated scenario entries.
        mutated = json.loads(original_summary.decode("utf-8"))
        mutated["modern_scorecard"]["populated_scenarios"] = (
            mutated["modern_scorecard"]["populated_scenarios"] + 1)
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "populated_scenarios" in "\n".join(
            data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # Caveats corpus drift against rescore run.rows_loaded.
        caveats_path = tmp_root / "web" / "src" / "receiptManifestCaveats.ts"
        original_caveats = caveats_path.read_bytes()
        caveats_path.write_bytes(original_caveats.replace(
            b"MANIFEST_CORPUS_ROWS = 1021190",
            b"MANIFEST_CORPUS_ROWS = 1021191"))
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert data["drift_count"] >= 1, data
        assert "MANIFEST_CORPUS_ROWS" in "\n".join(
            data["drift"]), data["drift"]
        caveats_path.write_bytes(original_caveats)


def test_w6_quality_gates_and_kernel_live_drift_detected():
    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td) / "repo"
        tmp_root.mkdir()
        _copy_audit_tree(tmp_root)

        # Recorded Gate-2 recall drift must fail.
        summary_path = tmp_root / "web" / "public" / "data" / \
            "receipts_summary.json"
        original_summary = summary_path.read_bytes()
        mutated = json.loads(original_summary.decode("utf-8"))
        mutated["quality_gates"]["gates"]["gate2_cascade_recall"][
            "recall"] = 0.648641
        summary_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert "gate2_cascade_recall" in "\n".join(data["drift"]), data["drift"]
        summary_path.write_bytes(original_summary)

        # Sample-flows kernel_live_by_salt drift must fail.
        samples_path = tmp_root / "web" / "public" / "data" / \
            "sample_flows.json"
        original_samples = samples_path.read_bytes()
        mutated = json.loads(original_samples.decode("utf-8"))
        dns = next(f for f in mutated["flows"]
                   if f["id"] == "dns_tunneling_attack")
        dns["snapshots"][1]["oracle"]["kernel_live_by_salt"][
            "0x00000000"]["gbdt"]["terminal_stage"] = "tier2_gbdt"
        samples_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert "sample_flows" in "\n".join(data["drift"]), data["drift"]
        samples_path.write_bytes(original_samples)

        # Snapshot provenance metadata drift must fail.
        mutated = json.loads(original_samples.decode("utf-8"))
        flood = next(f for f in mutated["flows"]
                     if f["id"] == "high_rate_syn_udp_flood")
        flood["snapshots"][0]["is_live_kernel_eval_point"] = True
        samples_path.write_text(
            json.dumps(mutated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        proc = _run("--root", str(tmp_root), "--json")
        assert proc.returncode != 0, proc.stdout
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        assert "is_live_kernel_eval_point" in "\n".join(data["drift"]), data["drift"]
        samples_path.write_bytes(original_samples)


def main():
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed, failed = [], []
    for name, fn in fns:
        try:
            fn()
            print("TEST %-58s PASS" % name)
            passed.append(name)
        except BaseException as exc:  # noqa: BLE001 - report and continue
            print("TEST %-58s FAIL  %s: %s"
                  % (name, type(exc).__name__, exc))
            failed.append(name)
    print("SUMMARY: %d passed, %d failed" % (len(passed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
