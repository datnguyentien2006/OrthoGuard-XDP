#!/usr/bin/env python3
"""Phase 5A (v2-next) Stage 2 tests: artifact existence/non-empty + zero-drift.

pytest-compatible (functions named ``test_*``), also runnable directly:
    python3 -B tests/v2/test_phase5_figures.py

What is checked
---------------
Always-run (no generated artifacts required):
  * the two new scripts and this test file exist and compile;
  * the stage-2 scripts' static contracts (harness default
    ``/tmp/og_4c_harness``, 10 trials / repeat=100000, the 7 latency paths,
    T4 reuse of ``tests/v2/test_phase4b2_live_redteam.py``'s
    ``scenario_table4_sustained_exfil`` / ``_sustained_exfil_args``, the
    six figure stems and all five required source receipts);
  * the five source receipts exist, parse, and agree with each other
    (C-parity receipt vs rescore ``frozen_model_load.c_parity``; verifier
    summary ``program[i]`` lines vs the per-program load-log
    ``processed N insns`` lines; 6-fold LODO structure);
  * the figure script contains no hardcoded receipt metric constants
    (AST numeric-literal intersection with distinctive source-receipt
    values is empty).

Artifact checks (skip with the generation command when absent):
  * ``latency-10trial-stats.json`` + ``-receipt.txt``: 10 trials,
    repeat=100000, 7 paths, required stats keys; stats independently
    recomputed from the raw per-trial ns/pkt values and compared with
    both the JSON stats and the receipt ``STATS`` lines (zero drift);
  * ``t4-5trial-stats.json`` + ``-receipt.txt``: 5 bidir + 5 RX-only
    single-mode trials (10 total, each with its own fresh testbed and
    teardown), stats independently recomputed from the per-trial
    summaries and compared with the JSON stats and receipt ``STATS``
    lines (zero drift), and the paired RX-minus-bidir byte difference
    recomputed from the trial pairs;
  * six figures x PDF+PNG (12 files) exist, > 1 kB, valid headers,
    PNG IHDR dimensions and pHYs chunk ~= 300 dpi, no extra files.

Honesty: this test file performs read-only checks. It does not run the
bench, netns/XDP, or the figure generator; when artifacts have not been
generated yet the artifact tests skip and name the exact command.
"""
import ast
import contextlib
import importlib.util
import io
import json
import math
import re
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (str(REPO), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:  # pytest is optional: the file also runs as a plain script
    import pytest
except ImportError:  # pragma: no cover - depends on the environment
    pytest = None


class SkipTest(Exception):
    """Skip marker used when pytest is not installed."""


def _skip(msg):
    if pytest is not None:
        pytest.skip(msg)
    raise SkipTest(msg)


SCRIPTS = {
    "bench": REPO / "scripts" / "v2_phase5_stats_bench.py",
    "figures": REPO / "scripts" / "v2_phase5_make_figures.py",
    "test": REPO / "tests" / "v2" / "test_phase5_figures.py",
}
PHASE5 = REPO / "docs" / "receipts" / "v2" / "phase5"
LAT_JSON = PHASE5 / "latency-10trial-stats.json"
LAT_TXT = PHASE5 / "latency-10trial-receipt.txt"
T4_JSON = PHASE5 / "t4-5trial-stats.json"
T4_TXT = PHASE5 / "t4-5trial-receipt.txt"
FIG_DIR = PHASE5 / "figures"

EXPECTED_STEMS = (
    "fig1_cascade_fpr_curves",
    "fig2_eot_adversarial_robustness",
    "fig3_kernel_latency_and_verifier",
    "fig4_lodo_and_modern_scorecard",
    "fig5_live_redteam_summary",
    "fig6_rule3_t4_5trial_ablation",
)
EXPECTED_FIG_FILES = tuple(
    "%s.%s" % (stem, ext)
    for stem in EXPECTED_STEMS for ext in ("pdf", "png"))

SOURCES = {
    "rescore": (REPO / "docs" / "receipts" / "v2" / "phase4c" /
                "phase2-errata-rescore.json"),
    "live": (REPO / "docs" / "receipts" / "v2" / "phase4c" /
             "live-redteam-metrics.json"),
    "bpf": (REPO / "docs" / "receipts" / "v2" / "phase4c" /
            "bpf-build-verifier-harness-receipt.txt"),
    "full_eval": (REPO / "docs" / "receipts" / "v2" / "phase4a2" /
                  "phase2-full-run-eval.json"),
    "cparity": (REPO / "docs" / "receipts" / "v2" / "phase4c" /
                "c-parity-receipt.txt"),
}
SOURCE_RELPATHS = {
    "phase2-errata-rescore.json",
    "live-redteam-metrics.json",
    "bpf-build-verifier-harness-receipt.txt",
    "phase2-full-run-eval.json",
    "c-parity-receipt.txt",
    "latency-10trial-stats.json",
    "t4-5trial-stats.json",
}

LATENCY_PATHS = (
    "entry_cached_drop",
    "entry_cached_pass(amortized)",
    "tier05",
    "tier1_clear_benign",
    "tier1_to_t2_gbdt_mtd",
    "tier1_to_t2_tinymlp",
    "tc_egress",
)
REQUIRED_STAT_KEYS = ("min", "median", "mean", "p95", "iqr", "max")


# ---------------------------------------------------------------------------
# shared pure helpers (independent recomputation; no imports of scripts)
# ---------------------------------------------------------------------------
def _percentile(sorted_vals, q):
    if not sorted_vals:
        raise ValueError("percentile of empty sequence")
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * q
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] +
                 (sorted_vals[c] - sorted_vals[f]) * (k - f))


def _compute_stats(values):
    vals = sorted(float(v) for v in values)
    n = len(vals)
    p25 = _percentile(vals, 0.25)
    med = _percentile(vals, 0.5)
    p75 = _percentile(vals, 0.75)
    p95 = _percentile(vals, 0.95)
    return {
        "n": n,
        "min": round(vals[0], 6),
        "p25": round(p25, 6),
        "median": round(med, 6),
        "mean": round(sum(vals) / n, 6),
        "p75": round(p75, 6),
        "p95": round(p95, 6),
        "iqr": round(p75 - p25, 6),
        "max": round(vals[-1], 6),
    }


def _close(a, b, tol=1e-5):
    return abs(float(a) - float(b)) <= tol + 1e-9 * abs(float(b))


def _assert_stats_close(got, expected, where):
    for key in ("n",) + REQUIRED_STAT_KEYS:
        assert key in got, "%s: missing stat key %r in %r" % (
            where, key, sorted(got))
        assert key in expected, "%s: missing expected stat %r" % (
            where, key)
        if key == "n":
            assert int(got[key]) == int(expected[key]), (
                "%s.n: %r != %r" % (where, got[key], expected[key]))
        else:
            assert _close(got[key], expected[key]), (
                "%s.%s: %r != %r" % (where, key, got[key],
                                     expected[key]))


def _parse_stats_lines(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "STATS":
            continue
        scope = parts[1]
        entry = {}
        for tok in parts[2:]:
            if "=" not in tok:
                continue
            key, raw = tok.split("=", 1)
            try:
                entry[key] = int(raw) if key == "n" else float(raw)
            except ValueError:
                entry[key] = raw
        if scope in out:
            raise AssertionError("duplicate STATS line for %r" % scope)
        out[scope] = entry
    return out


def _parse_verifier_insns(text):
    lines = text.splitlines()
    prog_re = re.compile(
        r"^libbpf: prog '([^']+)': -- BEGIN PROG LOAD LOG --\s*$")
    proc_re = re.compile(r"^processed (\d+) insns \(")
    entries = []
    for i, line in enumerate(lines):
        m = prog_re.match(line.strip())
        if not m:
            continue
        name = m.group(1)
        found = None
        for j in range(i + 1, min(i + 8, len(lines))):
            pm = proc_re.match(lines[j].strip())
            if pm:
                found = int(pm.group(1))
                break
        assert found is not None, (
            "no processed-insns line after prog %r" % name)
        entries.append({"name": name, "insns": found})
    summary = {
        int(i): int(n)
        for i, n in re.findall(
            r"program\[(\d+)\]: verified insns=(\d+)", text)
    }
    return entries, summary


def _parse_cparity(text):
    models = {}
    model_re = re.compile(
        r"^\s*([A-Za-z0-9_]+)\s+rows=(\d+)\s+mismatches=(\d+)\s*$")
    for line in text.splitlines():
        m = model_re.match(line)
        if m:
            models[m.group(1)] = {
                "rows": int(m.group(2)),
                "mismatches": int(m.group(3)),
            }
    total_m = re.search(
        r"TOTAL comparisons=(\d+)\s+mismatches=(\d+)", text)
    status_m = re.search(r"C_PARITY:\s*([A-Z]+)", text)
    assert total_m is not None, "c-parity receipt missing TOTAL line"
    assert status_m is not None, "c-parity receipt missing status"
    return {
        "models": models,
        "total_comparisons": int(total_m.group(1)),
        "total_mismatches": int(total_m.group(2)),
        "status": status_m.group(1),
    }


def _float_constants(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    vals = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) \
                and not isinstance(node.value, bool):
            vals.add(float(node.value))
    return vals


# ---------------------------------------------------------------------------
# always-run static / source-receipt checks
# ---------------------------------------------------------------------------
def test_phase5_stage2_files_present_and_compile():
    for key, path in SCRIPTS.items():
        assert path.is_file(), "%s missing: %s" % (key, path)
        text = path.read_text(encoding="utf-8")
        assert len(text) > 500, "%s unexpectedly small: %s" % (
            key, path)
        compile(text, str(path), "exec")

    bench = SCRIPTS["bench"].read_text(encoding="utf-8")
    for token in (
            "/tmp/og_4c_harness", "100000", "latency-10trial-stats",
            "t4-5trial-stats", "test_phase4b2_live_redteam",
            "_sustained_exfil_args", "scenario_table4_sustained_exfil",
            "_t4_block", "teardown_clean", '"median"', '"p95"', '"iqr"',
            "all_work_dirs_removed", "work_dir_removal_error"):
        assert token in bench, "bench script missing contract token %r" % (
            token,)
    assert re.search(r"DEFAULT_TRIALS\s*=\s*10\b", bench), \
        "bench DEFAULT_TRIALS must be 10"
    assert re.search(r"DEFAULT_REPEAT\s*=\s*100000\b", bench), \
        "bench DEFAULT_REPEAT must be 100000"
    assert re.search(r"DEFAULT_T4_TRIALS\s*=\s*5\b", bench), \
        "bench DEFAULT_T4_TRIALS must be 5"
    assert re.search(r"DEFAULT_HARNESS\s*=\s*\"/tmp/og_4c_harness\"",
                     bench), "bench DEFAULT_HARNESS must be /tmp/og_4c_harness"
    for path in LATENCY_PATHS:
        assert path in bench, "bench missing latency path %r" % path

    fig = SCRIPTS["figures"].read_text(encoding="utf-8")
    for stem in EXPECTED_STEMS:
        assert stem in fig, "figure script missing stem %r" % stem
    for name in SOURCE_RELPATHS:
        assert name in fig, "figure script missing required input %r" % name
    assert "MISSING REQUIRED FIGURE INPUT" in fig, (
        "figure script must fail loudly when an input receipt is missing")
    assert re.search(
        r"savefig\(\s*pdf\s*,\s*dpi\s*=\s*300\s*\)", fig), (
        "figure script must save PDFs with dpi=300")
    assert re.search(
        r"savefig\(\s*png\s*,\s*dpi\s*=\s*300\s*\)", fig), (
        "figure script must save PNGs with dpi=300")
    assert "phase5/figures" in fig.replace("\\", "/") or (
        "figures" in fig and "OUT_DIR" in fig), \
        "figure script output dir contract missing"


def test_phase5_source_receipts_present_and_zero_drift():
    for key, path in SOURCES.items():
        assert path.is_file(), "source receipt missing: %s" % path
        assert path.stat().st_size > 0, "source receipt empty: %s" % path

    rescore = json.loads(SOURCES["rescore"].read_text(encoding="utf-8"))
    live = json.loads(SOURCES["live"].read_text(encoding="utf-8"))
    full_eval = json.loads(SOURCES["full_eval"].read_text(encoding="utf-8"))
    cpar_text = SOURCES["cparity"].read_text(encoding="utf-8")
    bpf_text = SOURCES["bpf"].read_text(encoding="utf-8")

    # c-parity receipt agrees with the rescore JSON it was derived from.
    cpar = _parse_cparity(cpar_text)
    embedded = rescore["frozen_model_load"]["c_parity"]
    embedded_models = embedded["models"]
    assert cpar["status"] == "PASS", cpar
    assert set(cpar["models"].keys()) == set(embedded_models.keys()), (
        sorted(cpar["models"]), sorted(embedded_models))
    for name, rec in cpar["models"].items():
        assert rec["rows"] == embedded_models[name]["rows"], (
            name, rec, embedded_models[name])
        assert rec["mismatches"] == embedded_models[name]["mismatches"], (
            name, rec, embedded_models[name])
    assert cpar["total_comparisons"] == sum(
        r["rows"] for r in cpar["models"].values())
    assert cpar["total_mismatches"] == sum(
        r["mismatches"] for r in cpar["models"].values())
    assert embedded["rows_per_model"] * len(embedded_models) == \
        cpar["total_comparisons"], (
            embedded["rows_per_model"], len(embedded_models),
            cpar["total_comparisons"])

    # Verifier summary and load-log lines agree for every program.
    entries, summary = _parse_verifier_insns(bpf_text)
    assert len(entries) == 6, (
        "expected 6 verifier programs (entry/t05/tier1/gbdt/mlp/tc), "
        "got %d: %s" % (len(entries), [e["name"] for e in entries]))
    assert sorted(summary) == list(range(len(entries))), summary
    for idx, entry in enumerate(entries):
        assert summary[idx] == entry["insns"], (idx, entry, summary[idx])
        assert entry["insns"] > 0, entry
    assert "== verifier summary ==" in bpf_text
    assert "HARNESS: PASS" in bpf_text

    # 6-fold public LODO structure in phase4a2 full-run eval.
    lodo = full_eval["pillar2_public_lodo"]
    assert int(lodo["n_folds"]) == 6, lodo["n_folds"]
    assert len(lodo["folds"]) == 6, sorted(lodo["folds"].keys())
    for fk in sorted(lodo["folds"].keys()):
        fold = lodo["folds"][fk]
        assert fold.get("lodo_test"), (fk, "empty lodo_test")
        for model in ("teacher", "tier0_5"):
            for metric in ("recall_at_operating_point", "roc_auc",
                           "pr_auc", "f1"):
                val = fold[model][metric]
                assert isinstance(val, (int, float)) and not isinstance(
                    val, bool), (fk, model, metric, val)
    for macro in ("macro_pr_auc_teacher",
                  "macro_recall_at_operating_point_teacher",
                  "macro_roc_auc_teacher", "macro_roc_auc_tier0_5"):
        assert isinstance(lodo[macro], (int, float)), (macro, lodo[macro])

    # Rescore tables used by figures exist and are non-empty.
    t4 = rescore["table4_flow_cascade_and_operating_curve"]
    curve = t4["operating_curve_strict_tier2"]
    assert len(curve) == 4, sorted(curve.keys())
    headline_fam = t4["headline_cascade"]["per_cia_family_recall"]
    assert {"1", "2", "3"} <= set(headline_fam.keys()), headline_fam.keys()
    assert {"B2", "B4"} <= set(rescore["table7_eot_salt_aware"].keys())
    t6 = rescore["table6_modern_scorecard"]
    assert "tunnel_e2e_rate" in t6["dns_tunnel_vs_cdn"]
    assert "compound" in t6 and "compound_and_modern_dos" in t6

    # Live receipt drives fig5: R1-R6 present with expected delta fields.
    for sc in ("r1", "r2", "r3", "r4", "r5", "r6"):
        assert sc in live, "live receipt missing %s" % sc
    for sc in ("r1", "r2", "r4", "r5", "r6"):
        assert "pkts_seen_delta" in live[sc], (sc,)
        assert "verdict_block_delta" in live[sc], (sc,)
    assert "bidir_pkts_seen_delta" in live["r3"]
    assert "rx_only_pkts_seen_delta" in live["r3"]
    assert "dns_tunnel_vs_cdn" in live["r3"]
    assert "static_window" in live["r5"] and "rotated_window" in live["r5"]
    assert "gbdt_window_1_stages" in live["r6"]
    assert "mlp_window_stages" in live["r6"]
    assert isinstance(live["shipped_thresholds"], dict)


def test_phase5_figure_script_has_no_hardcoded_metrics():
    rescore = json.loads(SOURCES["rescore"].read_text(encoding="utf-8"))
    full_eval = json.loads(SOURCES["full_eval"].read_text(encoding="utf-8"))
    live = json.loads(SOURCES["live"].read_text(encoding="utf-8"))
    bpf_text = SOURCES["bpf"].read_text(encoding="utf-8")
    cpar_text = SOURCES["cparity"].read_text(encoding="utf-8")

    distinctive = set()
    headline = rescore[
        "table4_flow_cascade_and_operating_curve"]["headline_cascade"]
    for key in ("f1", "fpr", "recall", "pr_auc", "short_flow_recall"):
        distinctive.add(float(headline[key]))
    for metric in rescore["table4_flow_cascade_and_operating_curve"][
            "headline_cascade"]["per_cia_family_recall"].values():
        distinctive.add(float(metric["recall"]))
    t6 = rescore["table6_modern_scorecard"]
    for sec in ("dns_tunnel_vs_cdn", "compound", "compound_and_modern_dos",
                "bulk_exfil_vs_chunked_upload", "extra_regimes",
                "portscan_regimes"):
        for val in t6[sec].values():
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                distinctive.add(float(val))
    for m in rescore["table7_eot_salt_aware"]["B2"]["models"].values():
        if isinstance(m, dict):
            sub = m.get("salt_known", m)
            for key in ("roc_auc_adv", "roc_auc_clean"):
                if key in sub:
                    distinctive.add(float(sub[key]))
    lodo = full_eval["pillar2_public_lodo"]
    for macro in ("macro_pr_auc_teacher",
                  "macro_recall_at_operating_point_teacher",
                  "macro_roc_auc_teacher", "macro_roc_auc_tier0_5"):
        distinctive.add(float(lodo[macro]))
    distinctive.add(float(live["r2"]["pkts_seen_delta"]))
    distinctive.add(float(live["r2"]["verdict_block_delta"]))
    distinctive.add(float(live["r4"]["pkts_seen_delta"]))
    distinctive.add(float(live["r5"]["static_window"]["packets"]
                          ["block_rate"]))
    entries, _summary = _parse_verifier_insns(bpf_text)
    for entry in entries:
        distinctive.add(float(entry["insns"]))
    cpar = _parse_cparity(cpar_text)
    distinctive.add(float(cpar["total_comparisons"]))
    distinctive.add(float(cpar["total_mismatches"]))

    constants = _float_constants(SCRIPTS["figures"])
    # 0.0 is a ubiquitous zero/init constant, not a receipt metric literal.
    collided = sorted(
        v for v in distinctive
        if v in constants and v != 0.0)
    assert not collided, (
        "figure script appears to hardcode receipt metric constants: %r"
        % collided)


# ---------------------------------------------------------------------------
# artifact checks: latency 10-trial receipt
# ---------------------------------------------------------------------------
def _require_artifact_files(paths, what, cmd):
    missing = [str(p) for p in paths if not p.is_file() or
               p.stat().st_size == 0]
    if missing:
        _skip("%s not generated yet (%s); run: %s" % (
            what, ", ".join(missing), cmd))


def test_phase5_latency_stats_artifact():
    _require_artifact_files(
        (LAT_JSON, LAT_TXT), "phase5 latency receipts",
        "python3 scripts/v2_phase5_stats_bench.py --harness "
        "/tmp/og_4c_harness")
    data = json.loads(LAT_JSON.read_text(encoding="utf-8"))
    text = LAT_TXT.read_text(encoding="utf-8")

    assert data.get("schema") == \
        "orthoguard-v2-phase5a-latency-10trial/1", data.get("schema")
    assert data.get("generated_utc"), "missing generated_utc"
    assert "v2_phase5_stats_bench.py" in data.get("command", ""), \
        data.get("command")
    method = data["method"]
    assert method["trials"] == 10, method["trials"]
    assert method["repeat"] == 100000, method["repeat"]
    assert method["units"] == "ns/pkt", method["units"]
    assert tuple(method["paths"]) == LATENCY_PATHS, method["paths"]
    for key in REQUIRED_STAT_KEYS:
        assert key in method["statistics"], method["statistics"]

    trials = data["trials"]
    assert isinstance(trials, list) and len(trials) == 10, len(trials)
    assert [t["trial"] for t in trials] == list(range(1, 11))
    for tr in trials:
        assert tr["ok"] is True, tr
        assert tr["rc"] == 0, tr
        assert tr["harness_pass"] is True, tr
        assert tr["missing_paths"] == [], tr
        assert tr["repeat_mismatch"] == [], tr
        assert tr["error"] is None, tr
        assert set(tr["paths"].keys()) == set(LATENCY_PATHS), sorted(
            tr["paths"].keys())
        for path, entry in tr["paths"].items():
            assert isinstance(entry["retval"], int), (path, entry)
            assert entry["repeat"] == 100000, (path, entry)
            assert isinstance(entry["ns_per_pkt"], int), (path, entry)
            assert entry["ns_per_pkt"] >= 1, (path, entry)

    checks = data["checks"]
    assert checks["ok"] is True, checks
    assert checks["all_trials_ok"] is True, checks
    assert checks["all_paths_complete"] is True, checks
    assert checks["n_trials_requested"] == 10, checks
    assert checks["n_trials_rc0"] == 10, checks
    assert checks["n_harness_pass"] == 10, checks

    stats = data["stats"]
    assert set(stats.keys()) == set(LATENCY_PATHS), sorted(stats.keys())
    for path in LATENCY_PATHS:
        raw = [tr["paths"][path]["ns_per_pkt"] for tr in trials]
        expected = _compute_stats(raw)
        got = stats[path]
        for key in REQUIRED_STAT_KEYS:
            assert key in got, (path, key, sorted(got))
        _assert_stats_close(got, expected, "latency.stats.%s" % path)
        assert _close(got["iqr"], got["p75"] - got["p25"]), (
            path, got["iqr"], got["p75"] - got["p25"])
        assert got["p25"] <= got["median"] <= got["p75"] <= got["max"], (
            path, got)
        assert got["min"] <= got["p25"], (path, got)

    txt_stats = _parse_stats_lines(text)
    assert set(txt_stats.keys()) == set(LATENCY_PATHS), sorted(
        txt_stats.keys())
    for path in LATENCY_PATHS:
        _assert_stats_close(
            txt_stats[path], stats[path], "latency.txt.%s" % path)
    assert "PHASE5A_LATENCY_10TRIAL: PASS" in text
    assert "NOT native-XDP" in text
    assert "--bench-repeat 100000" in text
    for path in LATENCY_PATHS:
        assert path in text, path
    for tr in trials:
        assert "TRIAL %d" % tr["trial"] in text


# ---------------------------------------------------------------------------
# artifact checks: T4 5-trial receipt
# ---------------------------------------------------------------------------
def test_phase5_t4_stats_artifact():
    _require_artifact_files(
        (T4_JSON, T4_TXT), "phase5 T4 receipts",
        "sudo python3 scripts/v2_phase5_stats_bench.py --harness "
        "/tmp/og_4c_harness")
    data = json.loads(T4_JSON.read_text(encoding="utf-8"))
    text = T4_TXT.read_text(encoding="utf-8")

    assert data.get("schema") == \
        "orthoguard-v2-phase5a-t4-5trial/1", data.get("schema")
    assert data.get("generated_utc"), "missing generated_utc"
    method = data["method"]
    assert method["trials_per_mode"] == 5, method["trials_per_mode"]
    assert method["trials_total"] == 10, method["trials_total"]
    assert method["modes"] == ["bidir", "rx_only"], method["modes"]
    assert method["generator_module"] == \
        "tests/v2/test_phase4b2_live_redteam.py", method["generator_module"]
    gen_fn = method["generator_function"]
    assert "_sustained_exfil_args" in gen_fn, gen_fn
    assert "scenario_table4_sustained_exfil" in gen_fn, gen_fn
    assert method["generator_client_mode"] == "exfil_sustained"
    assert method["teardown_per_trial"] is True
    gen_args = method["generator_args"]
    assert "exfil_sustained" in gen_args, gen_args

    trials = data["trials"]
    assert isinstance(trials, list) and len(trials) == 10, len(trials)
    assert [t["trial"] for t in trials] == list(range(1, 11))
    expected_modes = ["bidir", "rx_only"] * 5
    assert [t["mode"] for t in trials] == expected_modes, [
        t["mode"] for t in trials]
    assert [t["pair_index"] for t in trials] == [
        1, 1, 2, 2, 3, 3, 4, 4, 5, 5], [t["pair_index"] for t in trials]
    for tr in trials:
        assert tr["ok"] is True, tr
        assert tr["scenario_ok"] is True, tr
        assert tr["teardown_clean"] is True, tr
        assert tr["error"] is None, tr
        td = tr["teardown"]
        assert isinstance(td, dict) and td.get("clean") is True, td
        assert tr.get("work_dir_removed") is True, tr
        assert tr.get("work_dir_removal_error") is None, tr
        assert td.get("netns_remaining") == [], td
        assert td.get("bpffs_files") == [], td
        assert td.get("bpffs_dirs") == [], td
        assert td.get("detach_errors") == [], td
        assert td.get("teardown_errors") == [], td
        assert isinstance(tr["summary"], dict), tr
        prefix = tr["mode"] + "_"
        res = tr["scenario_result"]
        assert isinstance(res, dict), res
        assert prefix + "exfil" in res, sorted(res.keys())
        block = res[prefix + "exfil"]
        assert block.get("detach_ok") is True, block
        assert block.get("daemon_errors") == [], block
        assert isinstance(tr.get("periodic_crossing_observed"), bool), tr

    checks = data["checks"]
    assert checks["ok"] is True, checks
    assert checks["n_trials_requested"] == 10, checks
    assert checks["n_trials_ok"] == 10, checks
    assert checks["n_bidir_trials_ok"] == 5, checks
    assert checks["n_rx_only_trials_ok"] == 5, checks
    assert checks["n_bidir_summaries"] == 5, checks
    assert checks["n_rx_only_summaries"] == 5, checks
    assert checks["all_teardowns_clean"] is True, checks
    assert checks["all_scenarios_ok"] is True, checks
    assert checks["all_trials_ok"] is True, checks
    assert checks["all_metric_stats_complete"] is True, checks
    assert checks["all_teardowns_recorded"] is True, checks
    assert checks["all_work_dirs_removed"] is True, checks
    assert checks["n_pairs"] == 5, checks
    assert checks["all_pairs_complete"] is True, checks

    metrics = method["metrics"]
    assert "bytes_sent" in metrics and "rows_sent" in metrics
    assert "stage_periodic_delta" in metrics
    assert "verdict_block_delta" in metrics
    stats = data["stats"]
    for mode in ("bidir", "rx_only"):
        ms = stats[mode]["metrics"]
        assert set(ms.keys()) == set(metrics), (
            mode, sorted(ms.keys()), sorted(metrics))
        mode_trials = [tr for tr in trials if tr["mode"] == mode]
        assert len(mode_trials) == 5, mode
        summaries = [tr["summary"] for tr in mode_trials]
        outcomes = {}
        completed = 0
        periodic = 0
        for tr in mode_trials:
            summary = tr["summary"]
            outcomes[summary["outcome"]] = outcomes.get(
                summary["outcome"], 0) + 1
            if summary["completed"]:
                completed += 1
            if tr.get("periodic_crossing_observed") is True:
                periodic += 1
        assert stats[mode]["outcome_counts"] == dict(sorted(
            outcomes.items())), (mode, stats[mode]["outcome_counts"],
                                 outcomes)
        assert stats[mode]["completed_count"] == completed, mode
        assert stats[mode]["periodic_crossing_count"] == periodic, mode
        for metric in metrics:
            raw = [s[metric] for s in summaries]
            expected = _compute_stats(raw)
            got = ms[metric]
            assert got.get("n") == 5, (mode, metric, got)
            for key in REQUIRED_STAT_KEYS:
                assert key in got, (mode, metric, key)
            _assert_stats_close(
                got, expected, "t4.stats.%s.%s" % (mode, metric))

    by_pair = {}
    for tr in trials:
        by_pair.setdefault(tr["pair_index"], {})[tr["mode"]] = tr
    assert sorted(by_pair.keys()) == [1, 2, 3, 4, 5]
    diffs = []
    expected_pairs = []
    for pair_index in sorted(by_pair.keys()):
        pair = by_pair[pair_index]
        assert set(pair.keys()) == {"bidir", "rx_only"}, pair
        b_bytes = pair["bidir"]["summary"]["bytes_sent"]
        rx_bytes = pair["rx_only"]["summary"]["bytes_sent"]
        diff = rx_bytes - b_bytes
        diffs.append(diff)
        expected_pairs.append({
            "pair_index": pair_index,
            "bidir_trial": pair["bidir"]["trial"],
            "rx_only_trial": pair["rx_only"]["trial"],
            "bidir_bytes_sent": b_bytes,
            "rx_only_bytes_sent": rx_bytes,
            "bytes_difference_rx_minus_bidir": diff,
        })
    md = stats["measured_difference"]["bytes_rx_minus_bidir"]
    _assert_stats_close(
        md, _compute_stats(diffs), "t4.stats.measured_difference")
    assert stats["measured_difference"]["pairs"] == expected_pairs

    txt_stats = _parse_stats_lines(text)
    expected_scopes = {
        "%s.%s" % (mode, metric)
        for mode in ("bidir", "rx_only") for metric in metrics}
    expected_scopes.add("measured_difference.bytes")
    assert set(txt_stats.keys()) == expected_scopes, (
        sorted(txt_stats.keys()), sorted(expected_scopes))
    for mode in ("bidir", "rx_only"):
        for metric in metrics:
            scope = "%s.%s" % (mode, metric)
            _assert_stats_close(
                txt_stats[scope], stats[mode]["metrics"][metric],
                "t4.txt." + scope)
    _assert_stats_close(
        txt_stats["measured_difference.bytes"], md,
        "t4.txt.measured_difference.bytes")
    assert "PHASE5A_T4_5TRIAL: PASS" in text
    assert "teardown_clean=True" in text
    for pair_index in range(1, 6):
        assert "PAIR %d " % pair_index in text
    for tr in trials:
        assert "TRIAL %d mode=%s" % (tr["trial"], tr["mode"]) in text


# ---------------------------------------------------------------------------
# artifact checks: 6 x PDF+PNG 300 dpi figures
# ---------------------------------------------------------------------------
def _png_phys_dpi(data):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    while pos + 12 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if ctype == b"pHYs" and length == 9:
            xppm = int.from_bytes(chunk[0:4], "big")
            yppm = int.from_bytes(chunk[4:8], "big")
            unit = chunk[8]
            return xppm, yppm, unit
        if ctype == b"IDAT":
            return None
        pos += 12 + length
    return None


def _png_dims(data):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AssertionError("bad PNG signature")
    if data[12:16] != b"IHDR":
        raise AssertionError("PNG missing IHDR")
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    return width, height


def test_phase5_figures_exist_nonempty_300dpi():
    if not FIG_DIR.is_dir():
        _skip("phase5 figures dir absent; run: python3 "
              "scripts/v2_phase5_make_figures.py")
    missing = [name for name in EXPECTED_FIG_FILES
               if not (FIG_DIR / name).is_file()]
    if missing:
        _skip("phase5 figures not generated yet (%s); run: python3 "
              "scripts/v2_phase5_make_figures.py" % ", ".join(missing))
    actual = sorted(
        p.name for p in FIG_DIR.iterdir() if p.is_file())
    assert actual == sorted(EXPECTED_FIG_FILES), (
        "figures dir files mismatch: actual=%r expected=%r" % (
            actual, sorted(EXPECTED_FIG_FILES)))
    for stem in EXPECTED_STEMS:
        pdf = FIG_DIR / (stem + ".pdf")
        png = FIG_DIR / (stem + ".png")
        assert pdf.stat().st_size > 1000, (pdf, pdf.stat().st_size)
        assert png.stat().st_size > 1000, (png, png.stat().st_size)
        pdf_bytes = pdf.read_bytes()
        assert pdf_bytes.startswith(b"%PDF-"), (pdf, pdf_bytes[:8])
        assert b"%%EOF" in pdf_bytes[-2048:], "%s: missing %%EOF" % pdf
        png_bytes = png.read_bytes()
        width, height = _png_dims(png_bytes)
        assert width >= 600 and height >= 400, (
            png, width, height)
        phys = _png_phys_dpi(png_bytes)
        assert phys is not None, "%s: missing pHYs chunk" % png
        xppm, yppm, unit = phys
        assert unit == 1, "%s: pHYs unit=%r expected 1 (per metre)" % (
            png, unit)
        xdpi = xppm * 0.0254
        ydpi = yppm * 0.0254
        assert abs(xdpi - 300.0) <= 1.0, (png, xdpi)
        assert abs(ydpi - 300.0) <= 1.0, (png, ydpi)


def test_phase5_artifact_json_is_readable_receipt_provenance():
    """Every generated JSON receipt carries a source path and honesty."""
    for path in (LAT_JSON, T4_JSON):
        if not path.is_file() or path.stat().st_size == 0:
            _skip("phase5 stats receipt absent: %s" % path)
    lat = json.loads(LAT_JSON.read_text(encoding="utf-8"))
    t4 = json.loads(T4_JSON.read_text(encoding="utf-8"))
    assert lat["environment"].get("honesty"), "latency honesty missing"
    assert "NOT native-XDP" in lat["environment"]["honesty"]
    assert t4["environment"].get("honesty"), "t4 honesty missing"
    assert "no native-XDP" in t4["environment"]["honesty"]
    assert t4["method"]["generator_module"] in (
        "tests/v2/test_phase4b2_live_redteam.py",)
    assert lat.get("command") and t4.get("command")


# --------------------------------------------------------------------------
# behavioral tests (temp dirs and stubs only; no bench/NetNS/figures run)
# --------------------------------------------------------------------------
def _load_script_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_phase5_fig3_rejects_non_monotone_and_inconsistent_iqr():
    figures = _load_script_module(
        "phase5_make_figures_fig3_validation_test", SCRIPTS["figures"])

    def _latency(**stat_overrides):
        stat = {
            "n": 1,
            "min": 10.0,
            "p25": 10.0,
            "median": 20.0,
            "p75": 30.0,
            "p95": 30.0,
            "max": 40.0,
            "iqr": 20.0,
        }
        stat.update(stat_overrides)
        return {
            "method": {"paths": ["p"], "trials": 1, "repeat": 1},
            "checks": {"ok": True},
            "environment": {"honesty": "x"},
            "stats": {"p": stat},
        }

    def _expect_value_error(latency, needle):
        try:
            figures.fig3_latency_insns(latency, "")
        except ValueError as exc:
            assert needle in str(exc), (needle, str(exc))
            return
        raise AssertionError(
            "fig3_latency_insns did not raise ValueError matching %r"
            % (needle,))

    _expect_value_error(
        _latency(p95=25.0), "non-monotone quantiles")
    _expect_value_error(
        _latency(iqr=20.5), "inconsistent iqr")


def test_phase5_save_figure_uses_dpi_300_for_pdf_and_png():
    figures = _load_script_module(
        "phase5_make_figures_dpi_test", SCRIPTS["figures"])
    calls = []

    class _StubFig:
        def savefig(self, path, **kwargs):
            calls.append((Path(path), dict(kwargs)))
            Path(path).write_bytes(b"stub")

    with tempfile.TemporaryDirectory() as td:
        pdf, png = figures.save_figure(_StubFig(), td, "figX")
        assert pdf == Path(td) / "figX.pdf", pdf
        assert png == Path(td) / "figX.png", png
        assert len(calls) == 2, calls
        assert calls[0][0].suffix == ".pdf", calls[0]
        assert calls[0][1].get("dpi") == 300, calls[0]
        assert calls[1][0].suffix == ".png", calls[1]
        assert calls[1][1].get("dpi") == 300, calls[1]


def test_phase5_figures_missing_or_empty_receipt_aborts_without_writing():
    figures = _load_script_module(
        "phase5_make_figures_abort_test", SCRIPTS["figures"])
    for case in ("missing", "empty"):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            inputs = []
            for key, _path, kind, label in figures.INPUTS:
                suffix = ".json" if kind == "json" else ".txt"
                path = tdp / (key + suffix)
                if key == "t4":
                    if case == "empty":
                        path.write_text("", encoding="utf-8")
                else:
                    path.write_text(
                        "{}" if kind == "json" else "stub\n",
                        encoding="utf-8")
                inputs.append((key, path, kind, label))
            out_dir = tdp / "figures"
            old_inputs = figures.INPUTS
            old_out_dir = figures.OUT_DIR
            err = io.StringIO()
            try:
                figures.INPUTS = tuple(inputs)
                figures.OUT_DIR = out_dir
                with contextlib.redirect_stderr(err):
                    rc = figures.main()
            finally:
                figures.INPUTS = old_inputs
                figures.OUT_DIR = old_out_dir
            assert rc != 0, (case, rc)
            assert "MISSING REQUIRED FIGURE INPUT" in err.getvalue(), (
                case, err.getvalue())
            assert "no figure was written" in err.getvalue(), (
                case, err.getvalue())
            written = sorted(
                p.name for p in out_dir.iterdir()) if out_dir.exists() else []
            assert written == [], (case, written)


def test_phase5_bench_missing_input_writes_no_receipt():
    bench = _load_script_module(
        "phase5_stats_bench_missing_input_test", SCRIPTS["bench"])
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        out_dir = tdp / "out"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = bench.main([
                "--harness", str(tdp / "no_harness"),
                "--xdp", str(tdp / "no_xdp.o"),
                "--tc", str(tdp / "no_tc.o"),
                "--out-dir", str(out_dir),
                "--skip-t4",
            ])
        text = err.getvalue()
        assert rc == 2, (rc, text)
        assert "LATENCY_INPUT_MISSING: harness not found" in text, text
        assert "LATENCY_INPUT_MISSING: xdp object not found" in text, text
        assert "LATENCY_INPUT_MISSING: tc object not found" in text, text
        assert not out_dir.exists() or not any(out_dir.iterdir()), (
            list(out_dir.iterdir()) if out_dir.exists() else [])


def test_phase5_bench_latency_failed_trial_bookkeeping():
    bench = _load_script_module(
        "phase5_stats_bench_failed_trial_test", SCRIPTS["bench"])
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        harness = tdp / "stub_harness"
        harness.write_bytes(b"stub")
        xdp = tdp / "xdp.o"
        xdp.write_bytes(b"x")
        tc = tdp / "tc.o"
        tc.write_bytes(b"x")
        paths = list(bench.LATENCY_PATHS)

        def good_stdout(base):
            lines_out = [
                "HARNESS: PASS", "harness_rc=0", "== summary: stub =="]
            for i, path in enumerate(paths):
                lines_out.append(
                    "%s retval=0 repeat=100000 %d ns/pkt"
                    % (path, base + i))
            return "\n".join(lines_out) + "\n"

        real_subprocess = bench.subprocess
        calls = []

        class _Shim:
            TimeoutExpired = real_subprocess.TimeoutExpired

            @staticmethod
            def run(argv, **kwargs):
                calls.append(list(argv))
                if len(calls) == 1:
                    raise real_subprocess.TimeoutExpired(argv, 5.0)
                if len(calls) == 2:
                    return types.SimpleNamespace(
                        returncode=1,
                        stdout="harness_rc=1\n== summary: failed ==\n",
                        stderr="stub failure\n")
                return types.SimpleNamespace(
                    returncode=0, stdout=good_stdout(100), stderr="")

        bench.subprocess = _Shim
        try:
            payload = bench.run_latency_section(
                harness, xdp, tc, 3, 100000, 5.0)
        finally:
            bench.subprocess = real_subprocess

        assert len(calls) == 3, calls
        tr_timeout, tr_fail, tr_ok = payload["trials"]
        assert tr_timeout["ok"] is False and tr_timeout["rc"] is None
        assert "timeout after 5.0s" in (tr_timeout["error"] or ""), (
            tr_timeout)
        assert tr_timeout["duration_s"] is not None, tr_timeout
        assert tr_fail["ok"] is False and tr_fail["rc"] == 1
        assert "rc=1" in (tr_fail["error"] or ""), tr_fail
        assert tr_fail["missing_paths"] == paths, tr_fail
        assert tr_fail["stderr_tail"] == "stub failure\n", tr_fail
        assert tr_ok["ok"] is True and tr_ok["rc"] == 0
        assert tr_ok["harness_pass"] is True, tr_ok
        checks = payload["checks"]
        assert checks["n_trials_requested"] == 3, checks
        assert checks["n_trials_rc0"] == 1, checks
        assert checks["all_trials_ok"] is False, checks
        assert checks["all_paths_complete"] is False, checks
        assert checks["ok"] is False, checks
        for path in paths:
            assert payload["stats"][path]["n"] == 1, (
                path, payload["stats"][path])
        txt = bench.build_latency_receipt_text(payload)
        assert "PHASE5A_LATENCY_10TRIAL: FAIL" in txt, txt
        assert "TRIAL 1 rc=None ok=False" in txt, txt
        assert "TRIAL 2 rc=1 ok=False" in txt, txt
        assert "TRIAL 3 rc=0 ok=True" in txt, txt


def test_phase5_bench_t4_failed_trial_bookkeeping():
    bench = _load_script_module(
        "phase5_stats_bench_t4_failed_test", SCRIPTS["bench"])
    created = []
    torn_down = []

    class _CtorFailTestbed:
        def __init__(self, work):
            created.append(Path(work))
            raise RuntimeError("ctor boom")

        def setup(self):
            raise AssertionError("setup must not run after ctor failure")

        def teardown(self):
            torn_down.append(True)
            return {"clean": True}

    class _RT:
        RedTeamTestbed = _CtorFailTestbed

    rec = bench._run_one_t4_trial(1, 1, "bidir", _RT, {})
    assert rec["ok"] is False, rec
    assert rec["scenario_ok"] is False, rec
    assert "ctor boom" in (rec["error"] or ""), rec
    assert torn_down == [], torn_down
    assert rec["teardown_clean"] is False, rec
    assert isinstance(rec["teardown"], dict), rec
    assert rec["teardown"].get("skipped") is True, rec
    assert rec["work_dir"], rec
    assert rec["work_dir_removed"] is True, rec
    assert rec["work_dir_removal_error"] is None, rec
    assert not Path(rec["work_dir"]).exists(), rec
    assert len(created) == 1 and not created[0].exists(), created


def test_phase5_bench_t4_teardown_and_rmtree_failure_bookkeeping():
    bench = _load_script_module(
        "phase5_stats_bench_t4_rmtree_test", SCRIPTS["bench"])
    torn_down = []
    work_dirs = []

    class _SetupFailTestbed:
        def __init__(self, work):
            work_dirs.append(Path(work))

        def setup(self):
            raise RuntimeError("setup boom")

        def teardown(self):
            torn_down.append(True)
            return {"clean": True, "teardown_errors": []}

    class _RT:
        RedTeamTestbed = _SetupFailTestbed

    real_rmtree = bench.shutil.rmtree
    rmtree_calls = []

    def _bad_rmtree(path, *args, **kwargs):
        rmtree_calls.append(path)
        raise OSError("rmtree boom")

    bench.shutil.rmtree = _bad_rmtree
    try:
        rec = bench._run_one_t4_trial(2, 1, "rx_only", _RT, {})
    finally:
        bench.shutil.rmtree = real_rmtree
    try:
        assert torn_down == [True], torn_down
        assert rec["scenario_ok"] is False, rec
        assert "setup boom" in (rec["error"] or ""), rec
        assert rec["teardown_clean"] is True, rec
        assert rec["work_dir_removed"] is False, rec
        assert "rmtree boom" in (rec["work_dir_removal_error"] or ""), rec
        assert rmtree_calls == [Path(rec["work_dir"])], (
            rmtree_calls, rec["work_dir"])
        assert rec["ok"] is False, rec
        _stats, checks = bench.build_t4_stats([rec, dict(rec)], 1)
        assert checks["all_work_dirs_removed"] is False, checks
        assert checks["ok"] is False, checks
    finally:
        for path in work_dirs:
            real_rmtree(path, ignore_errors=True)


def test_phase5_bench_t4_all_work_dirs_removed_gates_ok():
    bench = _load_script_module(
        "phase5_stats_bench_t4_checks_test", SCRIPTS["bench"])

    def _rec(trial, mode, work_dir_removed):
        return {
            "trial": trial,
            "pair_index": 1,
            "mode": mode,
            "ok": True,
            "scenario_ok": True,
            "teardown": {"clean": True},
            "teardown_clean": True,
            "work_dir": "/tmp/stub",
            "work_dir_removed": work_dir_removed,
            "work_dir_removal_error": None,
            "error": None,
            "summary": dict(
                {m: 1 for m in bench.T4_METRICS},
                outcome="blocked", completed=False),
            "periodic_crossing_observed": True,
        }

    records = [
        _rec(1, "bidir", True),
        _rec(2, "rx_only", True),
    ]
    _stats, checks = bench.build_t4_stats(records, 1)
    assert checks["all_work_dirs_removed"] is True, checks
    assert checks["ok"] is True, checks

    records[1]["work_dir_removed"] = False
    _stats, checks = bench.build_t4_stats(records, 1)
    assert checks["all_work_dirs_removed"] is False, checks
    assert checks["ok"] is False, checks


# --------------------------------------------------------------------------
# plain-script runner (pytest optional)
# --------------------------------------------------------------------------
def main():
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed, skipped, failed = [], [], []
    for name, fn in fns:
        try:
            fn()
            print("TEST %-58s PASS" % name)
            passed.append(name)
        except BaseException as exc:  # noqa: BLE001 - report and continue
            kind = type(exc).__name__
            if kind in ("SkipTest", "Skipped"):
                print("TEST %-58s SKIP  %s" % (name, exc))
                skipped.append(name)
            else:
                print("TEST %-58s FAIL  %s: %s" % (name, kind, exc))
                failed.append(name)
    print("SUMMARY: %d passed, %d skipped, %d failed"
          % (len(passed), len(skipped), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
