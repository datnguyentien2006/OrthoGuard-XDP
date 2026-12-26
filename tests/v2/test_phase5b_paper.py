#!/usr/bin/env python3
"""Phase 5B (v2-next) Stage 2 tests: reproducibility guide + TeX audit.

pytest-compatible (functions named ``test_*``), also runnable directly:

    python3 -B tests/v2/test_phase5b_paper.py

What is checked
---------------
* ``paper_v2/main.tex``, ``paper_v2/references.bib``,
  ``paper_v2/REPRODUCIBILITY.md`` and
  ``scripts/v2_phase5b_audit_tex.py`` exist and are non-trivial (the
  Python auditor is compiled to a temporary location with py_compile).
* The static TeX auditor passes on the real manuscript (rc=0,
  ``PHASE5B_TEX_AUDIT: PASS``, zero dangling refs, duplicate labels,
  missing cite keys, missing figures or lexical violations; all six
  expected figure PDFs resolved).
* The auditor catches an injected broken manuscript in a temporary
  directory (dangling ref, missing figure, bad citation, unnegated
  ``line-rate`` and a TODO marker) and reports each violation, so the
  PASS above is meaningful.
* Independent re-read (without importing the auditor) of the latency
  10-trial and T4 5+5 stats receipts: exact headline key values and their
  literal tokens in the manuscript.
* Frozen tracked ``paper/`` files are unchanged vs commit ``ad7eeb4`` when
  git is available; ``REPRODUCIBILITY.md`` names all six figure stems and
  references the Phase 5A receipt directory and manifest.

Honesty: these tests are read-only/offline. They do not build LaTeX, run
the benchmark, NetNS/XDP, or mutate git. If git is unavailable or the base
commit cannot be resolved, only that diff branch is skipped and reported.
"""
import importlib.util
import json
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]

try:  # pytest is optional: this file also runs as a plain script
    import pytest
except ImportError:  # pragma: no cover - depends on the environment
    pytest = None


class SkipTest(Exception):
    """Skip marker used when pytest is not installed."""


def _skip(msg):
    if pytest is not None:
        pytest.skip(msg)
    raise SkipTest(msg)


TEX = REPO / "paper_v2" / "main.tex"
BIB = REPO / "paper_v2" / "references.bib"
REPRO = REPO / "paper_v2" / "REPRODUCIBILITY.md"
AUDITOR = REPO / "scripts" / "v2_phase5b_audit_tex.py"
PHASE5 = REPO / "docs" / "receipts" / "v2" / "phase5"
PHASE4C = REPO / "docs" / "receipts" / "v2" / "phase4c"
LAT_JSON = PHASE5 / "latency-10trial-stats.json"
T4_JSON = PHASE5 / "t4-5trial-stats.json"
LIVE_JSON = PHASE4C / "live-redteam-metrics.json"
FIG_DIR = PHASE5 / "figures"

RECEIPT_SOURCES = {
    "docs/receipts/v2/phase5/latency-10trial-stats.json": LAT_JSON,
    "docs/receipts/v2/phase5/t4-5trial-stats.json": T4_JSON,
    "docs/receipts/v2/phase4c/phase2-errata-rescore.json":
        PHASE4C / "phase2-errata-rescore.json",
    "docs/receipts/v2/phase4c/live-redteam-metrics.json": LIVE_JSON,
    "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt":
        PHASE4C / "bpf-build-verifier-harness-receipt.txt",
    "docs/receipts/v2/phase4c/c-parity-receipt.txt":
        PHASE4C / "c-parity-receipt.txt",
}

EXPECTED_STEMS = (
    "fig1_cascade_fpr_curves",
    "fig2_eot_adversarial_robustness",
    "fig3_kernel_latency_and_verifier",
    "fig4_lodo_and_modern_scorecard",
    "fig5_live_redteam_summary",
    "fig6_rule3_t4_5trial_ablation",
)


def _run_script(script, tex_path, bib_path, json_mode=False, cwd=None):
    cmd = [sys.executable, "-B", str(script),
           "--tex", str(tex_path), "--bib", str(bib_path)]
    if json_mode:
        cmd.append("--json")
    return subprocess.run(
        cmd, cwd=str(cwd or REPO), capture_output=True, text=True,
        timeout=120)


def _run_auditor(tex_path, bib_path, json_mode=False, cwd=None):
    return _run_script(AUDITOR, tex_path, bib_path,
                       json_mode=json_mode, cwd=cwd)


def _load_auditor_module():
    spec = importlib.util.spec_from_file_location(
        "v2_phase5b_audit_tex_under_test", str(AUDITOR))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_temp_repo(tmp_dir, include_receipts=True):
    """Build a self-contained copy of the auditor fixture in tmp_dir.

    The copied auditor derives REPO from its own path, so it audits only the
    temporary tree (never the real receipts or manuscript).
    """
    tmp = Path(tmp_dir)
    script_dir = tmp / "scripts"
    script_dir.mkdir(parents=True)
    script = script_dir / AUDITOR.name
    shutil.copy2(AUDITOR, script)
    paper_dir = tmp / "paper"
    paper_dir.mkdir(parents=True)
    tex = paper_dir / "main.tex"
    bib = paper_dir / "references.bib"
    shutil.copy2(TEX, tex)
    shutil.copy2(BIB, bib)
    fig_dir = tmp / "docs" / "receipts" / "v2" / "phase5" / "figures"
    fig_dir.mkdir(parents=True)
    for stem in EXPECTED_STEMS:
        shutil.copy2(FIG_DIR / (stem + ".pdf"), fig_dir / (stem + ".pdf"))
    if include_receipts:
        for rel, src in RECEIPT_SOURCES.items():
            dest = tmp / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
    return tmp, script, tex, bib


def _inject_before_end(tex_path, injected):
    text = tex_path.read_text(encoding="utf-8")
    assert "\\end{document}" in text
    tex_path.write_text(
        text.replace("\\end{document}", injected + "\\end{document}", 1),
        encoding="utf-8")


def test_phase5b_files_present_and_compile():
    for path in (TEX, BIB, REPRO, AUDITOR):
        assert path.is_file(), "missing required Phase 5B file: %s" % path
        assert path.stat().st_size > 200, (
            "suspiciously small Phase 5B file: %s (%d bytes)"
            % (path, path.stat().st_size))

    tex_text = TEX.read_text(encoding="utf-8")
    assert "\\begin{document}" in tex_text, "main.tex has no document body"
    assert "\\end{document}" in tex_text, "main.tex is truncated"
    assert "\\includegraphics" in tex_text, "main.tex has no figures"

    bib_text = BIB.read_text(encoding="utf-8")
    assert bib_text.count("@") >= 10, "references.bib is non-trivial"
    assert "{" in bib_text and "}" in bib_text

    repro_text = REPRO.read_text(encoding="utf-8")
    assert len(repro_text) > 1500, "REPRODUCIBILITY.md is too short"
    assert "docs/receipts/v2/phase5/" in repro_text

    with tempfile.TemporaryDirectory(prefix="og_phase5b_compile_") as tmp:
        cfile = Path(tmp) / "v2_phase5b_audit_tex.pyc"
        py_compile.compile(str(AUDITOR), cfile=str(cfile), doraise=True)
        assert cfile.is_file() and cfile.stat().st_size > 1000

    source = AUDITOR.read_text(encoding="utf-8")
    assert "PHASE5B_TEX_AUDIT: PASS" in source
    assert "PHASE5B_TEX_AUDIT: FAIL" in source


def test_phase5b_tex_audit_passes():
    proc = _run_auditor(TEX, BIB)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, (
        "auditor rc=%d\n%s" % (proc.returncode, out[-4000:]))
    assert "PHASE5B_TEX_AUDIT: PASS" in proc.stdout, out[-4000:]

    jproc = _run_auditor(TEX, BIB, json_mode=True)
    assert jproc.returncode == 0, jproc.stderr[-2000:]
    data = json.loads(jproc.stdout)
    assert data["verdict"] == "PASS", data.get("failures")
    assert data["failures"] == []
    assert data["dangling_refs"] == []
    assert data["duplicate_labels"] == []
    assert data["missing_cite_keys"] == []
    assert data["uncited_bib_entries"] == []
    assert data["duplicate_bib_keys"] == []
    assert data["missing_figures"] == []
    assert data["missing_stems"] == []
    assert data["includegraphics"] == 6, data["includegraphics"]
    assert data["required_stems_present"] == 6, data["required_stems_present"]
    assert data["required_stems_total"] == 6
    assert data["labels"] > 0 and data["refs"] > 0
    assert data["cite_keys"] > 0 and data["bib_entries"] > 0
    assert data["lexical_violations"] == []
    assert data["marker_violations"] == []
    assert data["receipt_errors"] == []
    assert sorted(data["receipts_loaded"]) == [
        "bpf", "cparity", "latency", "live", "rescore", "t4"]
    assert data["numeric_checks_failed"] == 0
    assert data["numeric_checks_passed"] > 0
    by_label = {c["label"]: c for c in data["numeric_checks"]}
    assert by_label["harness failures == 0"]["ok"] is True
    assert by_label["C parity mismatches == 0"]["ok"] is True

    for stem in EXPECTED_STEMS:
        pdf = FIG_DIR / (stem + ".pdf")
        assert pdf.is_file(), "expected figure PDF not on disk: %s" % pdf
        assert stem in TEX.read_text(encoding="utf-8"), (
            "expected figure stem not referenced by main.tex: %s" % stem)


def test_phase5b_auditor_catches_defects():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_defect_") as tmp:
        tmp_dir = Path(tmp)
        broken_tex = tmp_dir / "broken.tex"
        tiny_bib = tmp_dir / "tiny.bib"
        broken_tex.write_text(
            "\\documentclass{article}\n"
            "\\begin{document}\n"
            "\\section{Test}\\label{sec:real}\n"
            "See Section~\\ref{sec:missing} and \\cite{ghost2020}.\n"
            "\\begin{figure}\n"
            "\\includegraphics[width=\\columnwidth]"
            "{figures/not_there.pdf}\n"
            "\\end{figure}\n"
            "Our prototype achieves line-rate throughput on every flow.\n"
            "TODO: fill in.\n"
            "\\end{document}\n",
            encoding="utf-8")
        tiny_bib.write_text(
            "@inproceedings{good2020,\n"
            "  title = {A Real Entry},\n"
            "  year = {2020}\n"
            "}\n",
            encoding="utf-8")

        proc = _run_auditor(broken_tex, tiny_bib, cwd=tmp_dir)
        out = proc.stdout + proc.stderr
        assert proc.returncode != 0, (
            "auditor wrongly passed a broken manuscript\n%s" % out[-3000:])
        assert "PHASE5B_TEX_AUDIT: FAIL (" in out, out[-3000:]
        assert "PHASE5B_TEX_AUDIT: PASS" not in out

        assert "dangling refs (1)" in out, out[-3000:]
        assert "sec:missing" in out
        assert "missing cite keys (1)" in out, out[-3000:]
        assert "ghost2020" in out
        assert "missing figure files (1)" in out, out[-3000:]
        assert "not_there.pdf" in out
        assert "lexical violations (1)" in out, out[-3000:]
        assert "line-rate" in out
        assert "forbidden markers (1)" in out, out[-3000:]
        assert "TODO" in out
        assert "required figure stems present: 0/6" in out, out[-3000:]


def test_phase5b_headline_numbers_match_receipts():
    latency = json.loads(LAT_JSON.read_text(encoding="utf-8"))
    stats = latency["stats"]
    gbdt_median = stats["tier1_to_t2_gbdt_mtd"]["median"]
    mlp_median = stats["tier1_to_t2_tinymlp"]["median"]
    assert gbdt_median == 202.5, gbdt_median
    assert mlp_median == 1206.0, mlp_median
    ratio = mlp_median / gbdt_median
    assert round(ratio, 4) == 5.9556, ratio
    assert round(ratio, 2) == 5.96, ratio
    assert stats["entry_cached_drop"]["median"] == 45.0
    assert stats["tc_egress"]["median"] == 29.0

    t4 = json.loads(T4_JSON.read_text(encoding="utf-8"))
    bidir_trial5 = [rec for rec in t4["trials"]
                    if rec.get("trial") == 5 and rec.get("mode") == "bidir"]
    assert len(bidir_trial5) == 1, len(bidir_trial5)
    trial5 = bidir_trial5[0]["summary"]
    assert trial5["bytes_sent"] == 16534, trial5["bytes_sent"]
    assert trial5["outcome"] == "stopped_at_ping", trial5["outcome"]
    diff = t4["stats"]["measured_difference"]["bytes_rx_minus_bidir"]
    assert diff["max"] == 252456.0, diff["max"]
    assert diff["mean"] == 50491.2, diff["mean"]
    assert diff["median"] == 0.0, diff["median"]
    assert t4["stats"]["bidir"]["metrics"]["bytes_sent"]["max"] == 268990.0
    assert t4["stats"]["bidir"]["metrics"]["egress_bytes_delta"][
        "median"] == 131.0

    live = json.loads(LIVE_JSON.read_text(encoding="utf-8"))
    assert live["r2"]["verdict_block_delta"] == 8109
    dns = live["r3"]["dns_tunnel_vs_cdn"]
    assert dns["tunnel"]["packets_blocked"] == 24
    assert dns["tunnel"]["packets_seen"] == 24
    assert dns["cdn"]["packets_blocked"] == 0
    assert dns["cdn"]["packets_seen"] == 24

    tex = TEX.read_text(encoding="utf-8")
    for token in ("202.5", "1206.0", "5.96", "5.9556",
                  "16,534", "268,990", "252,456", "50,491.2",
                  "8,109", "24/24", "0/24"):
        assert token in tex, "literal token missing from main.tex: %s" % token


def test_phase5b_frozen_paper_untouched():
    repro = REPRO.read_text(encoding="utf-8")
    for stem in EXPECTED_STEMS:
        assert stem in repro, (
            "REPRODUCIBILITY.md does not mention figure stem: %s" % stem)
    assert "docs/receipts/v2/phase5/" in repro
    assert "paper-numbers-manifest.md" in repro
    assert "docs/receipts/v2/phase5/figures/" in repro

    git = shutil.which("git")
    if git is None:
        _skip("git not available; frozen-paper diff branch skipped")
    try:
        proc = subprocess.run(
            [git, "diff", "--name-only", "ad7eeb4", "--", "paper"],
            cwd=str(REPO), capture_output=True, text=True, timeout=120)
    except OSError as exc:
        _skip("git could not be executed (%s); diff branch skipped" % exc)
    if proc.returncode != 0:
        _skip("git diff against ad7eeb4 unavailable (rc=%d): %s"
              % (proc.returncode, (proc.stderr or "").strip()[:300]))
    changed = [line.strip() for line in proc.stdout.splitlines()
               if line.strip()]
    assert changed == [], (
        "frozen tracked paper/* files changed vs ad7eeb4: %s" % changed)


def test_phase5b_sentence_splitter_and_negation_scope():
    mod = _load_auditor_module()

    # Sentence ends at [.!?] before whitespace, }, ), ], or end of text.
    text = "A claim.} Not a claim. More."
    assert mod.sentence_at(text, text.index("claim")) == "A claim."
    text = "A claim.) Next one."
    assert mod.sentence_at(text, text.index("claim")) == "A claim."
    text = "A claim.] Next one."
    assert mod.sentence_at(text, text.index("claim")) == "A claim."
    text = "A claim.\nNext one."
    assert mod.sentence_at(text, text.index("claim")) == "A claim."
    text = "Final claim."
    assert mod.sentence_at(text, text.index("claim")) == "Final claim."

    # TeX commands, braces and ref/label/cite keys are not negation evidence.
    assert mod.NEGATION_RE.search(
        mod.negation_scope("This is not a line-rate claim.")) is not None
    assert mod.NEGATION_RE.search(
        mod.negation_scope("See \\ref{sec:not-here} on line-rate.")) is None
    assert mod.NEGATION_RE.search(
        mod.negation_scope("Use \\notag{} and \\noindent line-rate.")) is None
    assert mod.NEGATION_RE.search(
        mod.negation_scope("As in \\cite{not2020}, line-rate.")) is None
    assert mod.NEGATION_RE.search(
        mod.negation_scope("Unsplit n{ot} line-rate.")) is None


def test_phase5b_tex_has_token_trailing_punctuation():
    mod = _load_auditor_module()
    assert mod.tex_has_token("ratio is 5.96.", "5.96") is True
    assert mod.tex_has_token("ratio is 5.96, then", "5.96") is True
    assert mod.tex_has_token("ratio is 5.96", "5.96") is True
    assert mod.tex_has_token("(5.96)", "5.96") is True
    assert mod.tex_has_token("{5.96}", "5.96") is True
    for bad in ("ratio is 15.96.", "ratio is 5.961,", "ratio is 5.96.1",
                "ratio is x5.96.", "ratio is 5.96x", "ratio is 1.5.96."):
        assert mod.tex_has_token(bad, "5.96") is False, bad


def test_phase5b_caption_and_next_sentence_regression():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_caption_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        _inject_before_end(
            tex,
            "A fixture setup sentence ends here.\n"
            "\\begin{figure}[t]\n"
            "\\caption{Our prototype achieves line-rate throughput.} "
            "This sentence is not about that claim.\n"
            "\\end{figure}\n"
            "\\begin{figure}[t]\n"
            "\\caption{This is not a line-rate claim.}\n"
            "\\end{figure}\n")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        violations = data["lexical_violations"]
        assert len(violations) == 1, violations
        assert "line-rate" in violations[0], violations
        assert "Our prototype achieves line-rate" in violations[0], violations


def test_phase5b_same_sentence_negation():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_negation_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        _inject_before_end(
            tex,
            "\\paragraph{Negation fixtures.}\n"
            "The prototype does not make a line-rate claim.\n"
            "The prototype makes a line-rate claim. It is not measured.\n"
            "The value 5.96 is not a Mpps measurement.\n")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        violations = data["lexical_violations"]
        assert len(violations) == 1, violations
        assert "The prototype makes a line-rate claim." in violations[0], (
            violations)


def test_phase5b_comment_stripping_and_escaped_percent():
    mod = _load_auditor_module()
    line = "A \\ref{kept} % \\ref{commented-out} line-rate"
    assert mod.strip_tex_comment(line) == "A \\ref{kept} "
    escaped = "100\\% done \\ref{kept}"
    assert mod.strip_tex_comment(escaped) == escaped
    assert mod.strip_tex_comment("a \\\\ b % gone") == "a \\\\ b "

    with tempfile.TemporaryDirectory(prefix="og_phase5b_comments_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        _inject_before_end(
            tex,
            "% \\ref{ghost-commented} line-rate TODO\n"
            "100\\% \\ref{ghost-active}\n")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        assert data["dangling_refs"] == ["ghost-active"], data["dangling_refs"]
        assert data["lexical_violations"] == [], data["lexical_violations"]
        assert data["marker_violations"] == [], data["marker_violations"]


def test_phase5b_duplicate_label_and_bib_keys_fail():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_dupes_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        _inject_before_end(
            tex,
            "\\label{sec:duplicate-fixture}\n"
            "\\label{sec:duplicate-fixture}\n")
        bib.write_text(
            bib.read_text(encoding="utf-8")
            + "\n@misc{dupkey2024,\n  title = {Duplicate One},\n"
              "  year = {2024}\n}\n"
              "@misc{dupkey2024,\n  title = {Duplicate Two},\n"
              "  year = {2024}\n}\n",
            encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        assert data["duplicate_labels"] == ["sec:duplicate-fixture"], (
            data["duplicate_labels"])
        assert data["duplicate_bib_keys"] == ["dupkey2024"], (
            data["duplicate_bib_keys"])
        assert "duplicate label: sec:duplicate-fixture" in data["failures"]
        assert "duplicate bib key: dupkey2024" in data["failures"]


def test_phase5b_non_dict_receipt_json_fails():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_listreceipt_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        latency = (tmp_dir / "docs" / "receipts" / "v2" / "phase5"
                   / "latency-10trial-stats.json")
        latency.write_text("[]\n", encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL"
        assert "latency" not in data["receipts_loaded"], (
            data["receipts_loaded"])
        expected = "latency-10trial-stats.json is not a JSON object (got list)"
        assert any(expected in err for err in data["receipt_errors"]), (
            data["receipt_errors"])
        assert any(expected in fail for fail in data["failures"]), (
            data["failures"])


def test_phase5b_latency_null_stats_fails_structured():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_nullstats_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        latency = (tmp_dir / "docs" / "receipts" / "v2" / "phase5"
                   / "latency-10trial-stats.json")
        data = json.loads(latency.read_text(encoding="utf-8"))
        data["stats"] = None
        latency.write_text(json.dumps(data), encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
        assert "Traceback" not in proc.stdout, proc.stdout[-2000:]
        res = json.loads(proc.stdout)
        assert res["verdict"] == "FAIL"
        expected = ("latency receipt field stats is not a JSON object "
                    "(got NoneType)")
        assert expected in res["receipt_errors"], res["receipt_errors"]
        assert any(expected in fail for fail in res["failures"]), (
            res["failures"])
        by_label = {c["label"]: c for c in res["numeric_checks"]}
        assert by_label["latency stats object"]["ok"] is False
        assert res["numeric_checks_failed"] > 0, res["numeric_checks_failed"]

        text_proc = _run_script(script, tex, bib, cwd=tmp_dir)
        text_out = text_proc.stdout + text_proc.stderr
        assert text_proc.returncode != 0, text_out[-2000:]
        assert "Traceback" not in text_out, text_out[-2000:]
        assert "PHASE5B_TEX_AUDIT: FAIL (" in text_out, text_out[-2000:]


def test_phase5b_t4_non_dict_trial_entry_fails_structured():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_badtrial_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        t4_path = (tmp_dir / "docs" / "receipts" / "v2" / "phase5"
                   / "t4-5trial-stats.json")
        data = json.loads(t4_path.read_text(encoding="utf-8"))
        bad_index = len(data["trials"])
        data["trials"].append("not-a-trial-object")
        t4_path.write_text(json.dumps(data), encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
        assert "Traceback" not in proc.stdout, proc.stdout[-2000:]
        res = json.loads(proc.stdout)
        assert res["verdict"] == "FAIL"
        expected = ("t4 receipt trials[%d] is not a JSON object (got str)"
                    % bad_index)
        assert expected in res["receipt_errors"], res["receipt_errors"]
        assert any(expected in fail for fail in res["failures"]), (
            res["failures"])
        by_label = {c["label"]: c for c in res["numeric_checks"]}
        assert by_label["T4 trials[%d] entry" % bad_index]["ok"] is False
        assert res["numeric_checks_failed"] > 0, res["numeric_checks_failed"]


def test_phase5b_t4_non_dict_summary_fails_structured():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_badsummary_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        t4_path = (tmp_dir / "docs" / "receipts" / "v2" / "phase5"
                   / "t4-5trial-stats.json")
        data = json.loads(t4_path.read_text(encoding="utf-8"))
        bad_index = None
        for idx, rec in enumerate(data["trials"]):
            if isinstance(rec, dict) and rec.get("trial") == 5:
                rec["summary"] = None
                bad_index = idx
                break
        assert bad_index is not None, "fixture receipt lacks trial 5"
        t4_path.write_text(json.dumps(data), encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
        assert "Traceback" not in proc.stdout, proc.stdout[-2000:]
        res = json.loads(proc.stdout)
        assert res["verdict"] == "FAIL"
        expected = ("t4 receipt trials[%d].summary is not a JSON object "
                    "(got NoneType)" % bad_index)
        assert expected in res["receipt_errors"], res["receipt_errors"]
        assert any(expected in fail for fail in res["failures"]), (
            res["failures"])
        by_label = {c["label"]: c for c in res["numeric_checks"]}
        assert by_label["T4 trials[%d].summary" % bad_index]["ok"] is False
        assert by_label["T4 trial 5 bytes_sent"]["ok"] is False
        assert res["numeric_checks_failed"] > 0, res["numeric_checks_failed"]


def test_phase5b_missing_tex_and_receipts_fail_loud():
    missing_tex = REPO / "paper_v2" / "definitely-missing-main.tex"
    assert not missing_tex.exists()
    proc = _run_auditor(missing_tex, BIB)
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0, out[-2000:]
    assert "error: TeX file not found" in out, out[-2000:]
    assert "PHASE5B_TEX_AUDIT: FAIL" in out, out[-2000:]
    assert "Traceback" not in out, out[-2000:]

    with tempfile.TemporaryDirectory(prefix="og_phase5b_missingrec_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        (tmp_dir / "docs" / "receipts" / "v2" / "phase5"
         / "t4-5trial-stats.json").unlink()
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        assert "t4" not in data["receipts_loaded"], data["receipts_loaded"]
        expected = "missing required receipt: docs/receipts/v2/phase5/"
        assert any(expected in err and "t4-5trial-stats.json" in err
                   for err in data["receipt_errors"]), data["receipt_errors"]
        assert any("t4-5trial-stats.json" in fail
                   for fail in data["failures"]), data["failures"]


def test_phase5b_temp_copy_without_receipts_fails_loud():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_noreceipts_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(
            tmp, include_receipts=False)
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL"
        assert data["receipts_loaded"] == [], data["receipts_loaded"]
        assert len(data["receipt_errors"]) == 6, data["receipt_errors"]
        assert all(err.startswith("missing required receipt: ")
                   for err in data["receipt_errors"]), data["receipt_errors"]
        assert all(fail in data["failures"] for fail in data["receipt_errors"])

        text_proc = _run_script(script, tex, bib, cwd=tmp_dir)
        text_out = text_proc.stdout + text_proc.stderr
        assert text_proc.returncode != 0, text_out[-2000:]
        assert "required receipts readable: 0/6" in text_out, text_out[-2000:]
        assert "missing required receipt" in text_out, text_out[-2000:]
        assert "PHASE5B_TEX_AUDIT: FAIL (" in text_out, text_out[-2000:]
        assert "PHASE5B_TEX_AUDIT: PASS" not in text_out


def test_phase5b_latency_ratio_string_median():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_strmedian_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        latency = (tmp_dir / "docs" / "receipts" / "v2" / "phase5"
                   / "latency-10trial-stats.json")
        data = json.loads(latency.read_text(encoding="utf-8"))
        data["stats"]["tier1_to_t2_gbdt_mtd"]["median"] = "202.5"
        data["stats"]["tier1_to_t2_tinymlp"]["median"] = "1206.0"
        latency.write_text(json.dumps(data), encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode == 0, (
            proc.stdout[-2000:] + proc.stderr[-2000:])
        res = json.loads(proc.stdout)
        by_label = {c["label"]: c for c in res["numeric_checks"]}
        assert by_label["latency median ratio (4dp)"]["ok"] is True
        assert by_label["latency median ratio (2dp)"]["ok"] is True
        assert res["numeric_checks_failed"] == 0

        data["stats"]["tier1_to_t2_gbdt_mtd"]["median"] = "N/A"
        latency.write_text(json.dumps(data), encoding="utf-8")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
        res = json.loads(proc.stdout)
        by_label = {c["label"]: c for c in res["numeric_checks"]}
        ratio_check = by_label["latency median ratio"]
        assert ratio_check["ok"] is False, ratio_check
        assert "cannot compute ratio from receipt" in ratio_check["detail"], (
            ratio_check)


def test_phase5b_zero_failure_checks_are_explicit():
    with tempfile.TemporaryDirectory(prefix="og_phase5b_zerofail_") as tmp:
        tmp_dir, script, tex, bib = _make_temp_repo(tmp)
        bpf = (tmp_dir / "docs" / "receipts" / "v2" / "phase4c"
               / "bpf-build-verifier-harness-receipt.txt")
        bpf_text = bpf.read_text(encoding="utf-8")
        old_summary = "== summary: 5264 checks, 0 failures =="
        assert old_summary in bpf_text
        bpf.write_text(
            bpf_text.replace(old_summary,
                             "== summary: 5264 checks, 2 failures =="),
            encoding="utf-8")
        cpar = (tmp_dir / "docs" / "receipts" / "v2" / "phase4c"
                / "c-parity-receipt.txt")
        cpar_text = cpar.read_text(encoding="utf-8")
        old_total = "TOTAL comparisons=200000 mismatches=0"
        assert old_total in cpar_text
        cpar.write_text(
            cpar_text.replace(old_total,
                              "TOTAL comparisons=200000 mismatches=2"),
            encoding="utf-8")
        # The literal tokens still exist, so only an explicit == 0 check fails.
        _inject_before_end(
            tex,
            "\\paragraph{Fixture token note.} The receipt mentions "
            "2 failures and 2 mismatches.\n")
        proc = _run_script(script, tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        res = json.loads(proc.stdout)
        by_label = {c["label"]: c for c in res["numeric_checks"]}
        assert by_label["harness failure count literal"]["ok"] is True
        assert by_label["C parity mismatch count literal"]["ok"] is True
        harness_check = by_label["harness failures == 0"]
        parity_check = by_label["C parity mismatches == 0"]
        assert harness_check["ok"] is False, harness_check
        assert parity_check["ok"] is False, parity_check
        assert "receipt reports 2 failures" in harness_check["detail"], (
            harness_check)
        assert "receipt reports 2 mismatches" in parity_check["detail"], (
            parity_check)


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
