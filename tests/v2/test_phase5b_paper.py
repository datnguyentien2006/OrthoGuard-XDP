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
* Phase 6 main-body internal-jargon audit: the real manuscript reports
  ``main_body_jargon_occurrences (0): []``; the six jargon patterns are
  flagged in a temporary minimal manuscript before the cutoff and allowed
  after ``\\appendices`` / ``\\bibliography{`` (TeX comments and
  ``\\includegraphics`` asset paths are ignored); TeX-spaced forms such as
  ``Phase~4A`` and ``Phase~5A`` are flagged; cutoff commands in the preamble
  (``\\bibliographystyle``, macro definitions) do not truncate the body and
  body jargon after them is still flagged.
* Phase 6 optional ``--log`` hygiene parser: a clean synthetic log reports
  total pages / references start page / main-body pages and passes; LaTeX
  errors, undefined references/citations, Overfull \\hbox, undefined font
  shapes, >30 Underfull \\hbox lines, a marker page >14, a missing marker,
  a missing ``Output written`` line, zero total pages, a marker page beyond
  total pages, marker page 0, and a missing log path each fail with
  structured output (no traceback).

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


def _run_script(script, tex_path, bib_path, json_mode=False, cwd=None,
                log_path=None):
    cmd = [sys.executable, "-B", str(script),
           "--tex", str(tex_path), "--bib", str(bib_path)]
    if log_path is not None:
        cmd.extend(["--log", str(log_path)])
    if json_mode:
        cmd.append("--json")
    return subprocess.run(
        cmd, cwd=str(cwd or REPO), capture_output=True, text=True,
        timeout=120)


def _run_auditor(tex_path, bib_path, json_mode=False, cwd=None,
                 log_path=None):
    return _run_script(AUDITOR, tex_path, bib_path,
                       json_mode=json_mode, cwd=cwd, log_path=log_path)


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


JARGON_TOKENS = (
    "Phase 4A",
    "Phase 4B",
    "Phase 4C",
    "Phase 5A",
    "Anti-Paperware",
    "docs/receipts/",
)


def _minimal_tex(before="", after=""):
    """Small valid .tex with a main body and an appendix section."""
    return (
        "\\documentclass{article}\n"
        "\\begin{document}\n"
        "\\section{Body}\\label{sec:body}\n"
        "Body prose line.\n"
        + before +
        "\\bibliographystyle{plain}\n"
        "\\bibliography{refs}\n"
        "\\appendices\n"
        "\\section{Appendix}\n"
        "Appendix prose line.\n"
        + after +
        "\\end{document}\n")


def test_phase6_main_body_jargon_clean():
    proc = _run_auditor(TEX, BIB)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, (
        "auditor rc=%d\n%s" % (proc.returncode, out[-4000:]))
    assert "PHASE5B_TEX_AUDIT: PASS" in proc.stdout, out[-4000:]
    assert "-- main-body internal jargon --" in proc.stdout, out[-4000:]
    assert "main_body_jargon_occurrences (0): []" in proc.stdout, (
        out[-4000:])
    assert "-- log hygiene --" in proc.stdout, out[-4000:]
    assert "log_checks: skipped" in proc.stdout, out[-4000:]

    jproc = _run_auditor(TEX, BIB, json_mode=True)
    assert jproc.returncode == 0, jproc.stderr[-2000:]
    data = json.loads(jproc.stdout)
    assert data["verdict"] == "PASS", data.get("failures")
    assert data["main_body_jargon_count"] == 0, (
        data["main_body_jargon_occurrences"])
    assert data["main_body_jargon_occurrences"] == []
    assert data["main_body_cutoff"] in (
        "\\bibliographystyle{", "\\bibliography{", "\\appendices"), (
        data["main_body_cutoff"])
    assert data["log_checks"] == "skipped", data["log_checks"]
    assert data["log_path"] is None, data["log_path"]
    assert data["log_error"] is None, data["log_error"]
    assert data["log_total_pages"] is None
    assert data["log_underfull_hbox"] is None
    assert not any("jargon" in fail for fail in data["failures"]), (
        data["failures"])


def test_phase6_main_body_jargon_detection_and_scope():
    with tempfile.TemporaryDirectory(prefix="og_phase6_jargon_") as tmp:
        tmp_dir = Path(tmp)
        tex = tmp_dir / "main.tex"
        bib = tmp_dir / "refs.bib"
        bib.write_text(
            "@misc{ref2020,\n  title = {Ref},\n  year = {2020}\n}\n",
            encoding="utf-8")

        def run_tex(text, json_mode=True):
            tex.write_text(text, encoding="utf-8")
            return _run_auditor(tex, bib, json_mode=json_mode, cwd=tmp_dir)

        # Every jargon pattern is flagged when it appears in the main body.
        for token in JARGON_TOKENS:
            proc = run_tex(_minimal_tex(before="Prose " + token + ".\n"))
            assert proc.returncode != 0, proc.stdout[-2000:]
            assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
            data = json.loads(proc.stdout)
            assert data["main_body_jargon_count"] == 1, (
                token, data["main_body_jargon_occurrences"])
            assert len(data["main_body_jargon_occurrences"]) == 1
            occ = data["main_body_jargon_occurrences"][0]
            assert token in occ, occ
            assert " at line " in occ, occ
            assert any(
                fail.startswith("main-body internal jargon: ")
                and token in fail for fail in data["failures"]), (
                token, data["failures"])

        # Text mode reports the occurrence under the dedicated heading.
        text_proc = run_tex(
            _minimal_tex(before="Prose Phase 4C leak.\n"), json_mode=False)
        text_out = text_proc.stdout + text_proc.stderr
        assert text_proc.returncode != 0, text_out[-2000:]
        assert "-- main-body internal jargon --" in text_out, text_out[-2000:]
        assert "main_body_jargon_occurrences (1):" in text_out, (
            text_out[-2000:])
        assert "Phase 4C at line 5:" in text_out, text_out[-2000:]
        assert "PHASE5B_TEX_AUDIT: FAIL (" in text_out, text_out[-2000:]

        # After \appendices (the earliest cutoff here) the same string is
        # allowed and must not be flagged.
        proc = run_tex(_minimal_tex(after="Appendix Phase 4C note.\n"))
        assert proc.returncode != 0, proc.stdout[-2000:]
        data = json.loads(proc.stdout)
        assert data["main_body_cutoff"] == "\\bibliographystyle{", (
            data["main_body_cutoff"])
        assert data["main_body_jargon_count"] == 0, (
            data["main_body_jargon_occurrences"])
        assert not any("jargon" in fail for fail in data["failures"])

        # \bibliography{ alone is a cutoff too: text after it is not flagged,
        # text before it is.
        bib_only_before = (
            "\\documentclass{article}\n"
            "\\begin{document}\n"
            "Body Phase 5A mention.\n"
            "\\bibliography{refs}\n"
            "\\end{document}\n")
        proc = run_tex(bib_only_before)
        data = json.loads(proc.stdout)
        assert data["main_body_cutoff"] == "\\bibliography{", (
            data["main_body_cutoff"])
        assert data["main_body_jargon_count"] == 1, (
            data["main_body_jargon_occurrences"])
        assert "Phase 5A" in data["main_body_jargon_occurrences"][0]

        bib_only_after = (
            "\\documentclass{article}\n"
            "\\begin{document}\n"
            "Body prose.\n"
            "\\bibliography{refs}\n"
            "After bibliography Phase 5A mention.\n"
            "\\end{document}\n")
        proc = run_tex(bib_only_after)
        data = json.loads(proc.stdout)
        assert data["main_body_cutoff"] == "\\bibliography{", (
            data["main_body_cutoff"])
        assert data["main_body_jargon_count"] == 0, (
            data["main_body_jargon_occurrences"])
        assert not any("jargon" in fail for fail in data["failures"])

        # \appendices as the earliest cutoff: after it is not flagged.
        app_only = (
            "\\documentclass{article}\n"
            "\\begin{document}\n"
            "Body prose.\n"
            "\\appendices\n"
            "Appendix Phase 4B mention.\n"
            "\\end{document}\n")
        proc = run_tex(app_only)
        data = json.loads(proc.stdout)
        assert data["main_body_cutoff"] == "\\appendices", (
            data["main_body_cutoff"])
        assert data["main_body_jargon_count"] == 0, (
            data["main_body_jargon_occurrences"])

        # Comments and \includegraphics asset paths are not main-body prose.
        ignored = _minimal_tex(
            before="% Phase 4C in a comment\n"
                   "\\includegraphics[width=\\columnwidth]"
                   "{../docs/receipts/v2/phase5/figures/fig1.pdf}\n")
        proc = run_tex(ignored)
        data = json.loads(proc.stdout)
        assert data["main_body_jargon_count"] == 0, (
            data["main_body_jargon_occurrences"])
        assert not any("jargon" in fail for fail in data["failures"])


def test_phase6_log_hygiene_clean_and_boundaries():
    with tempfile.TemporaryDirectory(prefix="og_phase6_cleanlog_") as tmp:
        tmp_dir = Path(tmp)
        clean_log = tmp_dir / "clean.log"
        clean_log.write_text(
            "This is pdfTeX\n"
            "Output written on main.xdv (12 pages, 1 byte).\n"
            "PHASE6_REFERENCES_START_PAGE: 11\n"
            "Underfull \\hbox (badness 10000) in paragraph at lines 10--11\n"
            "Underfull \\hbox (badness 10000) in paragraph at lines 12--13\n",
            encoding="utf-8")

        proc = _run_auditor(TEX, BIB, log_path=clean_log)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, (
            "auditor rc=%d\n%s" % (proc.returncode, out[-4000:]))
        assert "PHASE5B_TEX_AUDIT: PASS" in proc.stdout, out[-4000:]
        assert "-- log hygiene --" in proc.stdout, out[-4000:]
        assert "log_checks: checked" in proc.stdout, out[-4000:]
        assert "total_pages=12" in proc.stdout, out[-4000:]
        assert "references_start_page=11" in proc.stdout, out[-4000:]
        assert "main_body_pages=10" in proc.stdout, out[-4000:]
        assert "underfull_hbox=2 (limit <=30)" in proc.stdout, out[-4000:]

        jproc = _run_auditor(TEX, BIB, json_mode=True, log_path=clean_log)
        assert jproc.returncode == 0, jproc.stderr[-2000:]
        res = json.loads(jproc.stdout)
        assert res["verdict"] == "PASS", res["failures"]
        assert res["failures"] == []
        assert res["log_checks"] == "checked", res["log_checks"]
        assert res["log_path"] == str(clean_log), res["log_path"]
        assert res["log_error"] is None, res["log_error"]
        assert res["log_latex_errors"] == 0
        assert res["log_undefined_refs_cites"] == 0
        assert res["log_overfull_hbox"] == 0
        assert res["log_font_shape_undefined"] == 0
        assert res["log_underfull_hbox"] == 2
        assert res["log_underfull_hbox_limit"] == 30
        assert res["log_total_pages"] == 12
        assert res["log_references_start_page"] == 11
        assert res["log_references_start_page_limit"] == 14
        assert res["log_main_body_pages"] == 10
        assert res["main_body_jargon_count"] == 0

        # Boundaries: marker page 14 and 30 Underfull lines are accepted.
        boundary_log = tmp_dir / "boundary.log"
        boundary_log.write_text(
            "Output written on main.xdv (16 pages, 1 byte).\n"
            "PHASE6_REFERENCES_START_PAGE: 14\n"
            + "Underfull \\hbox (badness 10000) in paragraph at lines 1--2\n"
              * 30,
            encoding="utf-8")
        bproc = _run_auditor(TEX, BIB, json_mode=True,
                             log_path=boundary_log)
        assert bproc.returncode == 0, (
            bproc.stdout[-2000:] + bproc.stderr[-2000:])
        bres = json.loads(bproc.stdout)
        assert bres["verdict"] == "PASS", bres["failures"]
        assert bres["log_underfull_hbox"] == 30
        assert bres["log_references_start_page"] == 14
        assert bres["log_main_body_pages"] == 13
        assert bres["log_total_pages"] == 16


def test_phase6_log_hygiene_defects_missing_marker_and_missing_file():
    with tempfile.TemporaryDirectory(prefix="og_phase6_badlog_") as tmp:
        tmp_dir = Path(tmp)
        bad_log = tmp_dir / "bad.log"
        bad_lines = [
            "! LaTeX Error: Something broke.",
            "LaTeX Warning: Citation `ghost2020' on page 1 undefined "
            "on input line 4.",
            "LaTeX Warning: Reference `sec:ghost' on page 2 undefined "
            "on input line 5.",
            "Overfull \\hbox (12.0pt too wide) in paragraph at lines 6--7",
            "LaTeX Font Warning: Font shape `TU/ptm/m/n' undefined(Font) "
            "using `TU/lmr/m/n' instead.",
            "PHASE6_REFERENCES_START_PAGE: 15",
            "Output written on main.xdv (20 pages, 1 byte).",
        ] + [
            "Underfull \\hbox (badness 10000) in paragraph at lines %d--%d"
            % (i, i + 1) for i in range(31)
        ]
        bad_log.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")

        proc = _run_auditor(TEX, BIB, json_mode=True, log_path=bad_log)
        assert proc.returncode != 0, proc.stdout[-2000:]
        assert "Traceback" not in proc.stdout, proc.stdout[-2000:]
        assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
        res = json.loads(proc.stdout)
        assert res["verdict"] == "FAIL"
        assert res["log_checks"] == "checked", res["log_checks"]
        assert res["log_latex_errors"] == 1
        assert res["log_undefined_refs_cites"] == 2
        assert res["log_overfull_hbox"] == 1
        assert res["log_font_shape_undefined"] == 1
        assert res["log_underfull_hbox"] == 31
        assert res["log_total_pages"] == 20
        assert res["log_references_start_page"] == 15
        assert res["log_main_body_pages"] == 14
        for expected in (
                "log hygiene: latex_errors=1 (expected 0)",
                "log hygiene: undefined_refs_cites=2 (expected 0)",
                "log hygiene: overfull_hbox=1 (expected 0)",
                "log hygiene: font_shape_undefined=1 (expected 0)",
                "log hygiene: underfull_hbox=31 exceeds limit 30",
                "log hygiene: references_start_page=15 exceeds limit 14"):
            assert expected in res["failures"], (expected, res["failures"])

        text_proc = _run_auditor(TEX, BIB, log_path=bad_log)
        text_out = text_proc.stdout + text_proc.stderr
        assert text_proc.returncode != 0, text_out[-2000:]
        assert "Traceback" not in text_out, text_out[-2000:]
        assert "-- log hygiene --" in text_out, text_out[-2000:]
        assert "PHASE5B_TEX_AUDIT: FAIL (" in text_out, text_out[-2000:]

        # Missing PHASE6_REFERENCES_START_PAGE marker fails even if otherwise
        # clean.
        no_marker = tmp_dir / "no_marker.log"
        no_marker.write_text(
            "Output written on main.xdv (12 pages, 1 byte).\n",
            encoding="utf-8")
        nproc = _run_auditor(TEX, BIB, json_mode=True,
                             log_path=no_marker)
        assert nproc.returncode != 0, nproc.stdout[-2000:]
        nres = json.loads(nproc.stdout)
        assert nres["log_references_start_page"] is None
        assert nres["log_main_body_pages"] is None
        assert any("PHASE6_REFERENCES_START_PAGE marker missing" in fail
                   for fail in nres["failures"]), nres["failures"]

        # Missing log path -> structured failure, no traceback.
        missing_log = tmp_dir / "definitely-missing.log"
        assert not missing_log.exists()
        mproc = _run_auditor(TEX, BIB, log_path=missing_log)
        mout = mproc.stdout + mproc.stderr
        assert mproc.returncode != 0, mout[-2000:]
        assert "Traceback" not in mout, mout[-2000:]
        assert "log_checks: error" in mout, mout[-2000:]
        assert "log file not found" in mout, mout[-2000:]
        assert "PHASE5B_TEX_AUDIT: FAIL (" in mout, mout[-2000:]
        assert "PHASE5B_TEX_AUDIT: PASS" not in mout

        mjproc = _run_auditor(TEX, BIB, json_mode=True,
                              log_path=missing_log)
        assert mjproc.returncode != 0, mjproc.stdout[-2000:]
        assert "Traceback" not in mjproc.stdout, mjproc.stdout[-2000:]
        mres = json.loads(mjproc.stdout)
        assert mres["verdict"] == "FAIL"
        assert mres["log_checks"] == "error", mres["log_checks"]
        assert "log file not found" in mres["log_error"], mres["log_error"]
        assert str(missing_log) in mres["log_error"]
        assert any(
            fail.startswith("log hygiene: log file not found")
            for fail in mres["failures"]), mres["failures"]
        assert mres["log_total_pages"] is None


def test_phase6_jargon_tex_spacing_variants():
    with tempfile.TemporaryDirectory(prefix="og_phase6_jargon_tilde_") as tmp:
        tmp_dir = Path(tmp)
        tex = tmp_dir / "main.tex"
        bib = tmp_dir / "refs.bib"
        bib.write_text(
            "@misc{ref2020,\n  title = {Ref},\n  year = {2020}\n}\n",
            encoding="utf-8")
        for literal, canonical in (
                ("Phase~4A", "Phase 4A"),
                ("Phase~5A", "Phase 5A"),
                ("Phase\\ 4B", "Phase 4B"),
                ("Phase\\,4C", "Phase 4C")):
            tex.write_text(
                _minimal_tex(before="Prose " + literal + " mention.\n"),
                encoding="utf-8")
            proc = _run_auditor(tex, bib, json_mode=True, cwd=tmp_dir)
            assert proc.returncode != 0, (
                literal, proc.stdout[-2000:])
            assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
            data = json.loads(proc.stdout)
            occs = data["main_body_jargon_occurrences"]
            assert data["main_body_jargon_count"] == 1, (literal, occs)
            assert len(occs) == 1, (literal, occs)
            assert occs[0].startswith(canonical + " at line 5:"), (
                literal, occs[0])
            assert any(
                fail.startswith("main-body internal jargon: ")
                and canonical in fail for fail in data["failures"]), (
                literal, data["failures"])

        # Text mode reports the spaced occurrence too.
        tex.write_text(
            _minimal_tex(before="Prose Phase~4A leak.\n"), encoding="utf-8")
        text_proc = _run_auditor(tex, bib, cwd=tmp_dir)
        text_out = text_proc.stdout + text_proc.stderr
        assert text_proc.returncode != 0, text_out[-2000:]
        assert "Phase 4A at line 5:" in text_out, text_out[-2000:]


def test_phase6_main_body_bounds_ignore_preamble():
    mod = _load_auditor_module()

    # Preamble \bibliographystyle and a macro definition that expands to a
    # cutoff token must not truncate the main body.
    tex_clean = (
        "\\documentclass{article}\n"
        "\\bibliographystyle{plain}\n"
        "\\newcommand{\\appmarker}{\\appendices}\n"
        "\\begin{document}\n"
        "Body prose mentions Phase 4C here.\n"
        "\\end{document}\n")
    start, end, label = mod.main_body_bounds(tex_clean)
    assert start == tex_clean.index("\\begin{document}"), (start, end, label)
    assert end == len(tex_clean), (start, end, label)
    assert label == "whole file (no cutoff found)", label
    occs, _cut = mod.scan_main_body_jargon(tex_clean)
    assert len(occs) == 1, occs
    assert "Phase 4C" in occs[0]

    # With preamble cutoffs and a real body cutoff, the body cutoff wins and
    # jargon before it is still flagged.
    tex_with_body_cut = (
        "\\documentclass{article}\n"
        "\\bibliographystyle{plain}\n"
        "\\newcommand{\\appmarker}{\\appendices}\n"
        "\\begin{document}\n"
        "Body prose mentions Phase 5A here.\n"
        "\\bibliographystyle{plain}\n"
        "Reference list prose.\n"
        "\\end{document}\n")
    start, end, label = mod.main_body_bounds(tex_with_body_cut)
    assert start == tex_with_body_cut.index("\\begin{document}")
    assert end == tex_with_body_cut.index(
        "\\bibliographystyle{plain}", start)
    assert label == "\\bibliographystyle{", label
    occs, _cut = mod.scan_main_body_jargon(tex_with_body_cut)
    assert len(occs) == 1, occs
    assert "Phase 5A" in occs[0]

    # End-to-end through the CLI on a temp manuscript with a preamble that
    # contains \bibliographystyle and body jargon: still flagged.
    with tempfile.TemporaryDirectory(prefix="og_phase6_preamble_") as tmp:
        tmp_dir = Path(tmp)
        tex = tmp_dir / "main.tex"
        bib = tmp_dir / "refs.bib"
        bib.write_text(
            "@misc{ref2020,\n  title = {Ref},\n  year = {2020}\n}\n",
            encoding="utf-8")
        tex.write_text(
            "\\documentclass{article}\n"
            "\\bibliographystyle{plain}\n"
            "\\newcommand{\\appmarker}{\\appendices}\n"
            "\\begin{document}\n"
            "Body prose mentions Phase 4A here.\n"
            "\\end{document}\n",
            encoding="utf-8")
        proc = _run_auditor(tex, bib, json_mode=True, cwd=tmp_dir)
        assert proc.returncode != 0, proc.stdout[-2000:]
        assert "Traceback" not in proc.stderr, proc.stderr[-2000:]
        data = json.loads(proc.stdout)
        assert data["main_body_cutoff"] == "whole file (no cutoff found)", (
            data["main_body_cutoff"])
        assert data["main_body_jargon_count"] == 1, (
            data["main_body_jargon_occurrences"])
        assert "Phase 4A at line 5:" in data["main_body_jargon_occurrences"][0], (
            data["main_body_jargon_occurrences"])
        assert any(
            fail.startswith("main-body internal jargon: ")
            and "Phase 4A" in fail for fail in data["failures"]), (
            data["failures"])


def test_phase6_log_hygiene_page_count_requirements():
    mod = _load_auditor_module()
    with tempfile.TemporaryDirectory(prefix="og_phase6_logpages_") as tmp:
        tmp_dir = Path(tmp)

        def inspect(name, text):
            path = tmp_dir / name
            path.write_text(text, encoding="utf-8")
            return mod.inspect_latex_log(path)

        # Missing "Output written" line -> failure (not a warning).
        metrics, failures, warnings, error = inspect(
            "missing_total.log",
            "This is pdfTeX\n"
            "PHASE6_REFERENCES_START_PAGE: 11\n")
        assert error is None
        assert metrics["total_pages"] is None
        assert metrics["references_start_page"] == 11
        assert any("total pages line not found" in f for f in failures), (
            failures)
        assert not any("total pages" in w for w in warnings), warnings

        # Zero total pages -> failure.
        metrics, failures, warnings, error = inspect(
            "zero_total.log",
            "Output written on main.xdv (0 pages, 1 byte).\n"
            "PHASE6_REFERENCES_START_PAGE: 11\n")
        assert metrics["total_pages"] == 0
        assert any("total_pages=0 (expected >= 1)" in f for f in failures), (
            failures)

        # Marker page beyond total pages -> failure even if <= 14.
        metrics, failures, warnings, error = inspect(
            "marker_over_total.log",
            "Output written on main.xdv (12 pages, 1 byte).\n"
            "PHASE6_REFERENCES_START_PAGE: 13\n")
        assert metrics["total_pages"] == 12
        assert metrics["references_start_page"] == 13
        assert metrics["main_body_pages"] == 12
        assert any(
            "references_start_page=13 exceeds total_pages=12" in f
            for f in failures), failures
        assert not any("exceeds limit" in f for f in failures), failures

        # Marker page 0 -> failure (marker >= 1 and main_body_pages >= 0).
        metrics, failures, warnings, error = inspect(
            "marker_zero.log",
            "Output written on main.xdv (12 pages, 1 byte).\n"
            "PHASE6_REFERENCES_START_PAGE: 0\n")
        assert metrics["references_start_page"] == 0
        assert metrics["main_body_pages"] == -1
        assert any(
            "references_start_page=0 (expected >= 1)" in f
            for f in failures), failures
        assert any(
            "main_body_pages=-1 (expected >= 0)" in f for f in failures), (
            failures)

        # A well-formed log still yields no failures.
        metrics, failures, warnings, error = inspect(
            "ok.log",
            "Output written on main.xdv (12 pages, 1 byte).\n"
            "PHASE6_REFERENCES_START_PAGE: 11\n")
        assert error is None
        assert failures == [], failures
        assert warnings == [], warnings
        assert metrics["main_body_pages"] == 10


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
