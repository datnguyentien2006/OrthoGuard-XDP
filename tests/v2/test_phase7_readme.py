#!/usr/bin/env python3
"""Phase 7 (v2-next) tests for the read-only README truth auditor.

pytest-compatible (functions named ``test_*``), also runnable directly:

    python -B tests/v2/test_phase7_readme.py

What is checked
---------------
* ``scripts/v2_phase7_audit_readme.py`` passes on the real ``README.md``
  (rc 0, PASS text + JSON, 0 broken links, 0 lexical violations, 0 numeric
  drift, 99 number checks, 8/8 legacy cross-layer tokens, 0 CR bytes).
* Real README content invariants: LF-only, two preview PNGs exist non-empty
  and are embedded as Markdown images, required technical terms present.
* Broken relative links and embedded images are detected in a temporary
  copy (targets listed in ``broken_links``).
* Unnegated Anti-Paperware lexical claims are detected; the same claims in
  a negated sentence are allowed. Negation is clause/cell-scoped, abbreviation
  periods do not end sentences, and the frozen legacy v1 block is SHA-256
  pinned (an edit preserving the 8 legacy tokens still fails).
* Numeric drift against latency JSON, T4 JSON, manifest, live receipt,
  Phase 6 build/audit receipts and the verifier receipt is detected in
  temporary mutated copies, including flips of each green receipt verdict
  gate (harness, C parity, Phase 6 build/audit); link containment, table-cell
  clause boundaries, signed/tiny number_forms and absolute targets are checked.
* Default README resolution is cwd-independent; malformed receipt JSON,
  invalid-UTF-8 receipts, missing README and CRLF README are structured
  failures (no traceback).

Honesty: tests are read-only/offline. They never touch the real README
(temporary directories only) and never run builds, NetNS/XDP or git.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
AUDITOR = REPO / "scripts" / "v2_phase7_audit_readme.py"
README = REPO / "README.md"

LEGACY_TOKENS = (
    "0.0083", "176683", "44872", "0.9130", "104729", "400.2", "422.9",
    "458.2",
)
FROZEN_LEGACY_BLOCK_SHA256 = (
    "ed2c8e2effa12881198d5934216396c07f71587488fe9727e5462ba6172e338e")
PREVIEW_PNGS = (
    "docs/receipts/v2/phase5/figures/fig3_kernel_latency_and_verifier.png",
    "docs/receipts/v2/phase5/figures/fig5_live_redteam_summary.png",
)


def _run(*args, cwd=REPO):
    return subprocess.run(
        [sys.executable, "-B", str(AUDITOR), *args],
        cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=120)


def _load_auditor():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "v2_phase7_audit_readme_under_test", str(AUDITOR))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assert_no_traceback(proc):
    assert "Traceback" not in proc.stdout, proc.stdout
    assert "Traceback" not in proc.stderr, proc.stderr


def test_phase7_readme_audit_passes():
    proc = _run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    _assert_no_traceback(proc)
    out = proc.stdout
    for needle in (
            "PHASE7_README_AUDIT: PASS",
            "broken links (0): []",
            "lexical violations (0): []",
            "number checks:",
            "drift (0): []",
            "legacy tokens present (8/8): []",
            "cr_bytes: 0"):
        assert needle in out, (needle, out)
    assert "0 failed" in out, out

    jproc = _run("--json")
    assert jproc.returncode == 0, jproc.stdout + jproc.stderr
    _assert_no_traceback(jproc)
    data = json.loads(jproc.stdout)
    assert data["verdict"] == "PASS", data
    assert data["failures"] == [], data["failures"]
    assert data["number_checks_failed"] == 0, data["number_checks_failed"]
    assert data["number_checks_passed"] > 30, data["number_checks_passed"]
    assert data["legacy_tokens_missing"] == [], data["legacy_tokens_missing"]
    assert data["broken_links"] == [], data["broken_links"]
    assert data["lexical_violations"] == [], data["lexical_violations"]
    assert data["cr_bytes"] == 0, data["cr_bytes"]


def test_phase7_readme_lf_and_required_content():
    raw = README.read_bytes()
    assert raw.count(b"\r") == 0, "README.md must be LF-only"
    text = raw.decode("utf-8")
    for token in LEGACY_TOKENS:
        assert token in text, token
    for rel in PREVIEW_PNGS:
        path = REPO / rel
        assert path.is_file(), rel
        assert path.stat().st_size > 0, rel
        pattern = r"!\[[^\]]*\]\(" + re.escape(rel) + r"\)"
        assert re.search(pattern, text), rel
    for needle in (
            "WSL2", "BPF_PROG_TEST_RUN", "Tier-0.5", "Tier-1",
            "GBDT-MTD", "24:13:13"):
        assert needle in text, needle


def test_phase7_broken_link_and_image_detected():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        readme = tmp / "README.md"
        readme.write_bytes(
            b"# T\n\n![x](missing/fig.png)\n\n[doc](missing/doc.md)\n")
        proc = _run("--readme", str(readme), "--link-root", str(tmp))
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        assert "PHASE7_README_AUDIT: FAIL" in proc.stdout, proc.stdout

        jproc = _run(
            "--readme", str(readme), "--link-root", str(tmp), "--json")
        assert jproc.returncode != 0, jproc.stdout
        _assert_no_traceback(jproc)
        data = json.loads(jproc.stdout)
        assert data["verdict"] == "FAIL", data
        broken = "\n".join(data["broken_links"])
        assert "missing/fig.png" in broken, data["broken_links"]
        assert "missing/doc.md" in broken, data["broken_links"]
        assert len(data["broken_links"]) == 2, data["broken_links"]


def test_phase7_lexical_violations_detected_and_negation_allowed():
    base = README.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        readme = tmp / "README.md"

        bad = base + (
            b"\n\nThis system is bulletproof and unbreakable at line-rate "
            b"with Mpps on a native NIC.\n")
        readme.write_bytes(bad)
        proc = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        violations = "\n".join(data["lexical_violations"])
        for term in ("bulletproof", "unbreakable", "line-rate", "Mpps",
                     "native NIC"):
            assert term in violations, (term, data["lexical_violations"])
        assert data["broken_links"] == [], data["broken_links"]

        good = base + (
            b"\n\nThis is not a native-NIC, line-rate, or Mpps claim.\n")
        readme.write_bytes(good)
        proc2 = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc2.returncode == 0, proc2.stdout + proc2.stderr
        _assert_no_traceback(proc2)
        data2 = json.loads(proc2.stdout)
        assert data2["verdict"] == "PASS", data2
        assert data2["lexical_violations"] == [], data2["lexical_violations"]


def test_phase7_numeric_drift_detected():
    base = README.read_text(encoding="utf-8")
    mutations = (
        ("44.5", "44.6"),
        ("50,491.2", "50,491.3"),
        ("0.648641", "0.648642"),
        ("4,614", "4,615"),
    )
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        readme = tmp / "README.md"
        for old, new in mutations:
            assert old in base, old
            mutated = base.replace(old, new)
            assert mutated != base, old
            readme.write_bytes(mutated.encode("utf-8"))
            proc = _run(
                "--readme", str(readme), "--link-root", str(REPO),
                "--json")
            assert proc.returncode != 0, (old, proc.stdout)
            _assert_no_traceback(proc)
            data = json.loads(proc.stdout)
            assert data["verdict"] == "FAIL", (old, data)
            assert data["number_checks_failed"] >= 1, (old, data)
            drift = "\n".join(data["drift"])
            assert old in drift, (old, data["drift"])
            assert data["broken_links"] == [], (old, data["broken_links"])


def test_phase7_missing_readme_is_structured_failure():
    with tempfile.TemporaryDirectory() as td:
        missing = Path(td) / "nope.md"
        proc = _run("--readme", str(missing))
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        assert "README file not found" in proc.stdout, proc.stdout
        assert "failures: 1" in proc.stdout, proc.stdout
        assert "PHASE7_README_AUDIT: FAIL" in proc.stdout, proc.stdout


def test_phase7_crlf_detected():
    base = README.read_text(encoding="utf-8")
    crlf = base.replace("\n", "\r\n")
    assert "\r\n" in crlf
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        readme.write_bytes(crlf.encode("utf-8"))
        proc = _run("--readme", str(readme), "--link-root", str(REPO))
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        match = re.search(r"cr_bytes: (\d+)", proc.stdout)
        assert match is not None, proc.stdout
        assert int(match.group(1)) > 0, proc.stdout
        assert "PHASE7_README_AUDIT: FAIL" in proc.stdout, proc.stdout


def test_phase7_legacy_block_frozen_hash():
    module = _load_auditor()
    text = README.read_text(encoding="utf-8")
    span = module.legacy_block_span(text)
    assert span is not None, "frozen v1 legacy block markers not found"
    block = text[span[0]:span[1]]
    for token in LEGACY_TOKENS:
        assert token in block, token
    digest = hashlib.sha256(block.encode("utf-8")).hexdigest()
    assert digest == FROZEN_LEGACY_BLOCK_SHA256, digest


def test_phase7_legacy_block_edit_fails_hash():
    module = _load_auditor()
    text = README.read_text(encoding="utf-8")
    span = module.legacy_block_span(text)
    assert span is not None
    block = text[span[0]:span[1]]
    old = "Why OrthoGuard-XDP?"
    assert old in block, old
    new_block = block.replace(old, "Why OrthoGuard-XDP (edited)?", 1)
    mutated = text[:span[0]] + new_block + text[span[1]:]
    assert mutated != text
    for token in LEGACY_TOKENS:
        assert token in mutated, token
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        readme.write_bytes(mutated.encode("utf-8"))
        proc = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        failures = "\n".join(data["failures"])
        assert "legacy v1 block hash mismatch" in failures, data["failures"]
        assert data["broken_links"] == [], data["broken_links"]


def test_phase7_extended_drift_mutations_detected():
    base = README.read_text(encoding="utf-8")
    mutations = (
        ("0.870000", "0.870001"),      # manifest token
        ("24:13:13", "24:13:14"),      # README required literal
        ("0x3c6ef372", "0x3c6ef373"),  # live R5 new_salt receipt
        ("4/5", "4/6"),                # T4 bidir completed fraction
        ("334,082", "334,083"),        # Phase 6 main.pdf bytes receipt
        ("f6174ead", "e6174ead"),      # Phase 6 main.pdf sha256 receipt
    )
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        for old, new in mutations:
            assert old in base, old
            mutated = base.replace(old, new)
            assert mutated != base, old
            readme.write_bytes(mutated.encode("utf-8"))
            proc = _run(
                "--readme", str(readme), "--link-root", str(REPO),
                "--json")
            assert proc.returncode != 0, (old, proc.stdout)
            _assert_no_traceback(proc)
            data = json.loads(proc.stdout)
            assert data["verdict"] == "FAIL", (old, data)
            assert data["number_checks_failed"] >= 1, (old, data)
            drift = "\n".join(data["drift"])
            assert old in drift, (old, data["drift"])
            assert data["broken_links"] == [], (old, data["broken_links"])


def test_phase7_lexical_clause_scoped_negation():
    base = README.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        readme.write_bytes(
            base + b"\n\nNo downsides; bulletproof at line-rate.\n")
        proc = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        violations = "\n".join(data["lexical_violations"])
        assert "bulletproof" in violations, data["lexical_violations"]
        assert "line-rate" in violations, data["lexical_violations"]
        assert data["broken_links"] == [], data["broken_links"]


def test_phase7_lexical_abbreviation_not_sentence_end():
    base = README.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        readme.write_bytes(
            base + b"\n\nThis is not a hardware claim, e.g. line-rate.\n")
        proc = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "PASS", data
        assert data["lexical_violations"] == [], data["lexical_violations"]


def test_phase7_negated_then_unnegated_sentence_fails():
    base = README.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        readme.write_bytes(
            base + b"\n\nThis is not a hardware claim. "
            b"It is bulletproof at line-rate.\n")
        proc = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        violations = "\n".join(data["lexical_violations"])
        assert "bulletproof" in violations, data["lexical_violations"]
        assert "line-rate" in violations, data["lexical_violations"]


def test_phase7_link_containment_and_absolute_targets():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        root = tmp / "root"
        root.mkdir()
        (root / "doc.md").write_text("ok\n", encoding="utf-8")
        (tmp / "outside.md").write_text("outside\n", encoding="utf-8")
        readme = root / "README.md"
        readme.write_bytes(
            b"# T\n\n[ok](doc.md)\n[escape](../outside.md)\n"
            b"[abs](/etc/passwd)\n[drive1](C:/Windows/win.ini)\n"
            b"[drive2](C:\\Windows\\win.ini)\n")
        proc = _run(
            "--readme", str(readme), "--link-root", str(root), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        broken = data["broken_links"]
        joined = "\n".join(broken)
        assert len(broken) == 4, broken
        assert "../outside.md" in joined, broken
        assert "/etc/passwd" in joined, broken
        assert "C:/Windows/win.ini" in joined, broken
        assert "C:\\Windows\\win.ini" in joined, broken
        assert "doc.md" not in joined, broken


def test_phase7_default_readme_cwd_independent():
    with tempfile.TemporaryDirectory() as td:
        proc = _run("--json", cwd=Path(td))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "PASS", data
        assert Path(data["readme"]).resolve() == README.resolve(), data["readme"]


def test_phase7_malformed_receipt_structured_failure():
    module = _load_auditor()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        latency = tmp / module.LATENCY_REL
        latency.parent.mkdir(parents=True, exist_ok=True)
        latency.write_text("{not valid json", encoding="utf-8")
        t4 = tmp / module.T4_REL
        t4.write_text("[]", encoding="utf-8")
        original_repo = module.REPO
        module.REPO = tmp
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                rc = module.main([
                    "--readme", str(README),
                    "--link-root", str(REPO), "--json"])
        finally:
            module.REPO = original_repo
        assert rc == 1, buffer.getvalue()
        data = json.loads(buffer.getvalue())
        assert data["verdict"] == "FAIL", data
        failures = "\n".join(data["failures"])
        assert "invalid JSON receipt" in failures, data["failures"]
        assert "is not a JSON object" in failures, data["failures"]
        assert "missing required receipt" in failures, data["failures"]


def test_phase7_green_verdict_gates_flipped_fail():
    module = _load_auditor()
    with tempfile.TemporaryDirectory() as td:
        tmp = _copy_receipts(Path(td), module)
        rc, out, data = _main_with_repo(module, tmp)
        assert rc == 0, out
        assert data["verdict"] == "PASS", data["failures"]
        assert data["number_checks_failed"] == 0, data["failures"]

        gates = (
            (module.BPF_REL, b"HARNESS: PASS", b"HARNESS: FAIL",
             "BPF harness receipt verdict"),
            (module.BPF_REL, b"== summary: 5264 checks, 0 failures ==",
             b"== summary: 5264 checks, 3 failures ==",
             "BPF harness receipt verdict"),
            (module.PARITY_REL, b"C_PARITY: PASS", b"C_PARITY: FAIL",
             "C parity receipt verdict"),
            (module.PARITY_REL, b"TOTAL comparisons=200000 mismatches=0",
             b"TOTAL comparisons=200000 mismatches=2",
             "C parity receipt verdict"),
            (module.LATEX_BUILD_REL, b"rc: 0", b"rc: 1",
             "phase6 build receipt verdict"),
            (module.LATEX_BUILD_REL, b"errors=0", b"errors=2",
             "phase6 build receipt verdict"),
            (module.LATEX_BUILD_REL, b"undefined_ref_or_cite=0",
             b"undefined_ref_or_cite=1", "phase6 build receipt verdict"),
            (module.LATEX_BUILD_REL, b"overfull_hbox=0", b"overfull_hbox=1",
             "phase6 build receipt verdict"),
            (module.LATEX_BUILD_REL, b"font_shape_undefined=0",
             b"font_shape_undefined=1", "phase6 build receipt verdict"),
            (module.TEX_AUDIT_REL, b"PHASE5B_TEX_AUDIT: PASS",
             b"PHASE5B_TEX_AUDIT: FAIL",
             "phase6 paper audit receipt verdict"),
            (module.TEX_AUDIT_REL,
             b"numeric token checks: 93 passed, 0 failed",
             b"numeric token checks: 93 passed, 4 failed",
             "phase6 paper audit receipt verdict"),
        )
        for rel, old, new, label in gates:
            path = tmp / rel
            original = path.read_bytes()
            assert old in original, (rel, old)
            mutated = original.replace(old, new)
            assert mutated != original, (rel, old)
            path.write_bytes(mutated)
            try:
                rc, out, data = _main_with_repo(module, tmp)
            finally:
                path.write_bytes(original)
            assert rc == 1, (rel, old, out)
            assert data["verdict"] == "FAIL", (rel, old, data)
            failures = "\n".join(data["failures"])
            assert label in failures, (rel, old, data["failures"])
            assert data["number_checks_failed"] >= 1, (rel, old, data)
            drift = "\n".join(data["drift"])
            assert label in drift, (rel, old, data["drift"])


def test_phase7_lexical_table_cell_boundary():
    base = README.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        readme = Path(td) / "README.md"
        readme.write_bytes(
            base + b"\n\n| no native NIC support | bulletproof at line-rate |\n")
        proc = _run(
            "--readme", str(readme), "--link-root", str(REPO), "--json")
        assert proc.returncode != 0, proc.stdout
        _assert_no_traceback(proc)
        data = json.loads(proc.stdout)
        assert data["verdict"] == "FAIL", data
        violations = "\n".join(data["lexical_violations"])
        assert "bulletproof" in violations, data["lexical_violations"]
        assert "line-rate" in violations, data["lexical_violations"]
        assert "native NIC" not in violations, data["lexical_violations"]
        assert data["broken_links"] == [], data["broken_links"]


def test_phase7_number_forms_sign_and_tiny():
    module = _load_auditor()
    neg = module.number_forms(-0.25)
    assert neg == ["-0.25"], neg
    assert all(float(form) < 0 for form in neg), neg
    positive = module.number_forms(0.25)
    assert positive == ["0.25"], positive
    neg_big = module.number_forms(-50491.2)
    assert "-50,491.2" in neg_big, neg_big
    assert all(float(f.replace(",", "")) < 0 for f in neg_big), neg_big
    neg_int = module.number_forms(-176683.0)
    assert "-176,683" in neg_int, neg_int
    assert all(float(f.replace(",", "")) < 0 for f in neg_int), neg_int
    tiny = module.number_forms(1e-12)
    assert "0" not in tiny and "-0" not in tiny, tiny
    assert "1e-12" in tiny, tiny
    neg_tiny = module.number_forms(-1e-12)
    assert "0" not in neg_tiny and "-0" not in neg_tiny, neg_tiny
    assert "-1e-12" in neg_tiny, neg_tiny
    assert all(float(form) < 0 for form in neg_tiny), neg_tiny
    assert "0" in module.number_forms(0.0), module.number_forms(0.0)


def test_phase7_invalid_utf8_receipt_structured_failure():
    module = _load_auditor()
    with tempfile.TemporaryDirectory() as td:
        tmp = _copy_receipts(Path(td), module)
        for rel in (module.TEX_AUDIT_REL, module.T4_REL,
                    module.MANIFEST_REL):
            path = tmp / rel
            original = path.read_bytes()
            path.write_bytes(b"\xff\xfe\x80not valid utf-8\n")
            try:
                rc, out, data = _main_with_repo(module, tmp)
            finally:
                path.write_bytes(original)
            assert rc == 1, (rel, out)
            assert data["verdict"] == "FAIL", (rel, data)
            failures = "\n".join(data["failures"])
            assert ("unreadable receipt: %s" % rel) in failures, (
                rel, data["failures"])
            assert "Traceback" not in out, (rel, out)


def _copy_receipts(tmp, module):
    rels = tuple(getattr(module, name) for name in (
        "LATENCY_REL", "T4_REL", "LIVE_REL", "BPF_REL", "PARITY_REL",
        "MANIFEST_REL", "LATEX_BUILD_REL", "TEX_AUDIT_REL"))
    for rel in rels:
        src = REPO / rel
        assert src.is_file(), rel
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return tmp


def _main_with_repo(module, repo_root):
    """Run module.main in-process against a temp receipt root (read-only)."""
    original_repo = module.REPO
    module.REPO = repo_root
    buffer = io.StringIO()
    try:
        with contextlib.redirect_stdout(buffer):
            rc = module.main([
                "--readme", str(README),
                "--link-root", str(REPO), "--json"])
    finally:
        module.REPO = original_repo
    out = buffer.getvalue()
    assert "Traceback" not in out, out
    return rc, out, json.loads(out)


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
