#!/usr/bin/env python3
"""Phase 5B deterministic, read-only static auditor for paper_v2/main.tex.

Standalone CLI (stdlib only, ASCII output, deterministic):

    python3 scripts/v2_phase5b_audit_tex.py \
        --tex paper_v2/main.tex --bib paper_v2/references.bib [--json]

Checks (exit 0 iff every check passes):
  1. label/ref structure (ignoring TeX comments): duplicate labels and
     dangling refs are failures.
  2. citation keys vs BibTeX keys: missing citation keys are failures;
     uncited BibTeX entries are reported as a warning.
  3. \\includegraphics targets resolved relative to the .tex directory:
     missing files are failures, and all six expected figure stems must be
     included as PDFs.
  4. Anti-Paperware lexical scan: line-rate, Mpps, native NIC, bulletproof,
     unbreakable must appear only in a sentence with an explicit negation;
     literal TODO / PLACEHOLDER / XXX markers are failures.
  5. Receipt-backed numerical cross-checks: values are read from the receipts
     under docs/receipts/v2/ on disk (repo root = parent of this script's
     directory) and checked against numeric tokens present in the .tex.
     Missing/unreadable required receipts fail loudly (nonzero exit).
  6. Main-body internal-jargon scan: from \\begin{document} up to the
     earliest cutoff (\\appendices, \\bibliography{ or \\bibliographystyle{)
     that occurs at or after \\begin{document}, or to end of file when no
     such cutoff exists; prose must not mention internal phase labels
     (Phase 4A/4B/4C, Phase 5A, tolerating TeX spacing such as ~ or "\\ "),
     Anti-Paperware or docs/receipts/ (\\includegraphics asset paths are
     masked so the six figure includes are not treated as prose).
  7. Optional --log PATH LaTeX build-log hygiene: 0 errors, 0 undefined
     references/citations, 0 Overfull \\hbox, 0 undefined font shapes,
     <= 30 Underfull \\hbox lines, an "Output written on ... (N pages"
     line with N >= 1, the PHASE6_REFERENCES_START_PAGE marker present,
     1 <= marker <= min(14, total pages), and main_body_pages >= 0.

No file is modified. No build, test, NetNS, XDP or git command is run.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

EXPECTED_FIGURE_STEMS = (
    "fig1_cascade_fpr_curves",
    "fig2_eot_adversarial_robustness",
    "fig3_kernel_latency_and_verifier",
    "fig4_lodo_and_modern_scorecard",
    "fig5_live_redteam_summary",
    "fig6_rule3_t4_5trial_ablation",
)

RECEIPTS = {
    "rescore": "docs/receipts/v2/phase4c/phase2-errata-rescore.json",
    "live": "docs/receipts/v2/phase4c/live-redteam-metrics.json",
    "bpf": "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt",
    "cparity": "docs/receipts/v2/phase4c/c-parity-receipt.txt",
    "latency": "docs/receipts/v2/phase5/latency-10trial-stats.json",
    "t4": "docs/receipts/v2/phase5/t4-5trial-stats.json",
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

LATENCY_DETAIL = {
    "entry_cached_drop": ("min", "p95", "iqr", "max"),
    "tier1_to_t2_tinymlp": ("min", "p95", "iqr", "max"),
    "tc_egress": ("min", "median", "p95", "iqr"),
}

# Literal tokens explicitly required by the Phase 5B dispatch brief. These are
# presence-only checks; every numeric value compared against receipts is read
# from the receipts at runtime (see check_receipts below).
REQUIRED_LITERAL_TOKENS = (
    # 10-trial latency
    "202.5", "1206.0", "5.9556", "5.96",
    "43", "46.55", "1.5", "47",
    "1027", "1509.45", "108", "1698",
    "26", "29", "31", "2.75",
    # T4 5+5 and Phase 4C live T4/R2/R3 anchors
    "8,109", "24/24", "0/24", "16,534", "268,990", "252,456",
    "50,491.2", "131",
    # Phase 4C rescore headline / thresholds / Tier-1 share
    "-2965", "558", "599",
    "0.648641", "0.784707", "0.031073", "0.996316", "0.103628",
    "16.67", "0.16",
    # Verifier / harness / C-parity
    "4,614", "32,361", "5,264", "483", "487", "200,000",
)

NEGATION_RE = re.compile(
    r"\b(?:not|no|never|neither|nor|without|cannot|can't|isn't|aren't|"
    r"doesn't|don't|won't)\b",
    re.IGNORECASE,
)

LEXICAL_PATTERNS = (
    ("line-rate", re.compile(r"line[\s-]?rate", re.IGNORECASE)),
    ("Mpps", re.compile(r"\bmpps\b", re.IGNORECASE)),
    ("native NIC", re.compile(r"native[\s-]?nic\b", re.IGNORECASE)),
    ("bulletproof", re.compile(r"bulletproof", re.IGNORECASE)),
    ("unbreakable", re.compile(r"unbreakable", re.IGNORECASE)),
)

MARKER_RE = re.compile(r"\b(?:TODO|PLACEHOLDER|XXX)\b")
SENTENCE_END_RE = re.compile(r"[.!?](?=\s|[})\]]|$)")
REF_KEY_RE = re.compile(
    r"\\(?:ref|eqref|autoref|pageref|label|[cC]ite[a-zA-Z]*)\*?"
    r"(?:\s*\[[^\]]*\])*\s*\{[^{}]*\}")
TEX_COMMAND_RE = re.compile(r"\\(?:[A-Za-z@]+\*?|.)")
BRACES_RE = re.compile(r"[{}]")
INCLUDEGRAPHICS_RE = re.compile(
    r"\\includegraphics\*?\s*(?:\[[^\]]*\]\s*)*\{[^{}]*\}")
MAIN_BODY_CUTOFF_PATTERNS = (
    ("\\appendices", r"\\appendices\b"),
    ("\\bibliography{", r"\\bibliography\s*\{"),
    ("\\bibliographystyle{", r"\\bibliographystyle\s*\{"),
)
# TeX spacing between "Phase" and the label: whitespace, ~, backslash-space
# and explicit TeX spacing commands (e.g. Phase~4A, Phase\ 4A, Phase\quad 4A).
PHASE_SPACING_RE = (
    r"(?:\s|~|\\[ ,;:!]|\\(?:quad|qquad|enspace|thinspace|space)(?![A-Za-z]))+")
JARGON_PATTERNS = (
    ("Phase 4A", re.compile(r"Phase" + PHASE_SPACING_RE + r"4A",
                            re.IGNORECASE)),
    ("Phase 4B", re.compile(r"Phase" + PHASE_SPACING_RE + r"4B",
                            re.IGNORECASE)),
    ("Phase 4C", re.compile(r"Phase" + PHASE_SPACING_RE + r"4C",
                            re.IGNORECASE)),
    ("Phase 5A", re.compile(r"Phase" + PHASE_SPACING_RE + r"5A",
                            re.IGNORECASE)),
    ("Anti-Paperware", re.compile(r"Anti-Paperware", re.IGNORECASE)),
    ("docs/receipts/", re.compile(r"docs/receipts/", re.IGNORECASE)),
)
LOG_UNDERFULL_LIMIT = 30
LOG_REFERENCES_START_PAGE_LIMIT = 14


def negation_scope(sentence):
    """Strip TeX commands, braces and ref/label/cite keys from a sentence."""
    scope = REF_KEY_RE.sub(" ", sentence)
    scope = TEX_COMMAND_RE.sub(" ", scope)
    scope = BRACES_RE.sub(" ", scope)
    return scope


def strip_tex_comment(line):
    """Remove an unescaped % comment from one TeX line."""
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "%":
            return line[:i]
        i += 1
    return line


def clean_tex_lines(tex_text):
    return [strip_tex_comment(line) for line in tex_text.splitlines()]


def mask_includegraphics(text):
    """Blank out \\includegraphics commands, preserving line breaks.

    Figure asset paths live under docs/receipts/ and are legitimate main-body
    TeX arguments; they are not prose, so the jargon scan ignores them while
    keeping character offsets (and therefore line numbers) unchanged.
    """
    def _blank(match):
        return re.sub(r"[^\n]", " ", match.group(0))
    return INCLUDEGRAPHICS_RE.sub(_blank, text)


def main_body_bounds(tex_clean):
    """Return (start, end, cutoff_label) for the main-body region.

    The body starts at \\begin{document} (or offset 0 when it is absent).
    Only cutoff commands at or after that start count, so preamble commands
    such as \\bibliographystyle or macros do not truncate the body; when no
    in-body cutoff exists the body runs to the end of the file.
    """
    doc = tex_clean.find("\\begin{document}")
    start = doc if doc >= 0 else 0
    cuts = []
    for label, pattern in MAIN_BODY_CUTOFF_PATTERNS:
        for match in re.finditer(pattern, tex_clean):
            if match.start() >= start:
                cuts.append((match.start(), label))
    if cuts:
        cut_pos, cut_label = min(cuts)
    else:
        cut_pos, cut_label = len(tex_clean), "whole file (no cutoff found)"
    return start, cut_pos, cut_label


def scan_main_body_jargon(tex_clean):
    """Scan main-body prose for internal phase labels / receipt paths.

    Returns (occurrences, cutoff_label); occurrences are sorted by line.
    """
    masked = mask_includegraphics(tex_clean)
    start, end, cut_label = main_body_bounds(tex_clean)
    body = masked[start:end]
    raw = []
    for pattern_name, pattern in JARGON_PATTERNS:
        for match in pattern.finditer(body):
            abs_pos = start + match.start()
            line_no = tex_clean.count("\n", 0, abs_pos) + 1
            lo = max(0, match.start() - 40)
            hi = min(len(body), match.end() + 40)
            snippet = " ".join(body[lo:hi].split())
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            raw.append((line_no, abs_pos, pattern_name, snippet))
    raw.sort()
    occurrences = [
        "%s at line %d: '%s'" % (name, line_no, snippet)
        for line_no, _pos, name, snippet in raw
    ]
    return occurrences, cut_label


def inspect_latex_log(log_path):
    """Parse a LaTeX build log for hygiene checks.

    Returns (metrics, failures, warnings, error). When the log is missing or
    unreadable, metrics is None and error carries a structured message.
    """
    path = Path(log_path)
    if not path.is_file():
        return None, [], [], "log file not found: %s" % path
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, [], [], "unreadable log file: %s (%s)" % (path, exc)

    lines = text.splitlines()
    latex_errors = sum(1 for line in lines if line.startswith("!"))
    undefined_refs_cites = sum(
        1 for line in lines
        if re.search(r"undefined", line, re.IGNORECASE)
        and re.search(r"reference|citation", line, re.IGNORECASE))
    overfull_hbox = sum(1 for line in lines if "Overfull \\hbox" in line)
    font_shape_undefined = sum(
        1 for line in lines
        if "font shape" in line.lower() and "undefined" in line.lower())
    underfull_hbox = sum(1 for line in lines if "Underfull \\hbox" in line)
    total_pages = None
    for line in lines:
        match = re.search(r"Output written on .*\((\d+) pages?", line)
        if match:
            total_pages = int(match.group(1))
    start_pages = [int(m.group(1)) for m in re.finditer(
        r"PHASE6_REFERENCES_START_PAGE:\s*(\d+)", text)]
    references_start_page = start_pages[-1] if start_pages else None
    main_body_pages = (references_start_page - 1
                       if references_start_page is not None else None)

    metrics = {
        "latex_errors": latex_errors,
        "undefined_refs_cites": undefined_refs_cites,
        "overfull_hbox": overfull_hbox,
        "font_shape_undefined": font_shape_undefined,
        "underfull_hbox": underfull_hbox,
        "underfull_hbox_limit": LOG_UNDERFULL_LIMIT,
        "total_pages": total_pages,
        "references_start_page": references_start_page,
        "references_start_page_limit": LOG_REFERENCES_START_PAGE_LIMIT,
        "main_body_pages": main_body_pages,
    }

    log_failures = []
    log_warnings = []
    if latex_errors:
        log_failures.append(
            "log hygiene: latex_errors=%d (expected 0)" % latex_errors)
    if undefined_refs_cites:
        log_failures.append(
            "log hygiene: undefined_refs_cites=%d (expected 0)"
            % undefined_refs_cites)
    if overfull_hbox:
        log_failures.append(
            "log hygiene: overfull_hbox=%d (expected 0)" % overfull_hbox)
    if font_shape_undefined:
        log_failures.append(
            "log hygiene: font_shape_undefined=%d (expected 0)"
            % font_shape_undefined)
    if underfull_hbox > LOG_UNDERFULL_LIMIT:
        log_failures.append(
            "log hygiene: underfull_hbox=%d exceeds limit %d"
            % (underfull_hbox, LOG_UNDERFULL_LIMIT))
    if total_pages is None:
        log_failures.append(
            "log hygiene: total pages line not found "
            "(no 'Output written on ... (N pages' line)")
    elif total_pages < 1:
        log_failures.append(
            "log hygiene: total_pages=%d (expected >= 1)" % total_pages)
    if references_start_page is None:
        log_failures.append(
            "log hygiene: PHASE6_REFERENCES_START_PAGE marker missing")
    else:
        if references_start_page < 1:
            log_failures.append(
                "log hygiene: references_start_page=%d (expected >= 1)"
                % references_start_page)
        if total_pages is not None and references_start_page > total_pages:
            log_failures.append(
                "log hygiene: references_start_page=%d exceeds "
                "total_pages=%d" % (references_start_page, total_pages))
        if references_start_page > LOG_REFERENCES_START_PAGE_LIMIT:
            log_failures.append(
                "log hygiene: references_start_page=%d exceeds limit %d"
                % (references_start_page, LOG_REFERENCES_START_PAGE_LIMIT))
    if main_body_pages is not None and main_body_pages < 0:
        log_failures.append(
            "log hygiene: main_body_pages=%d (expected >= 0)"
            % main_body_pages)
    return metrics, log_failures, log_warnings, None


def unique_sorted(items):
    return sorted(set(items))


def tex_has_token(tex, token):
    pattern = (r"(?<![0-9A-Za-z.,])" + re.escape(token)
               + r"(?![0-9A-Za-z])(?!\.[0-9])")
    return re.search(pattern, tex) is not None


def number_forms(value):
    """Candidate decimal strings for a numeric value as printed in the paper."""
    forms = []
    if isinstance(value, bool) or value is None:
        return forms
    if isinstance(value, int):
        forms.extend([str(value), "{:,}".format(value)])
        return unique_sorted(forms)
    if isinstance(value, float):
        if value.is_integer():
            iv = int(value)
            forms.extend([str(value), str(iv), "{:,}".format(iv)])
            return unique_sorted(forms)
        forms.append(repr(value))
        s = ("%.10f" % value).rstrip("0").rstrip(".")
        forms.append(s)
        if "." in s:
            ip, fp = s.split(".", 1)
        else:
            ip, fp = s, ""
        try:
            ipc = "{:,}".format(int(ip))
        except ValueError:
            ipc = ip
        forms.append(ipc + ("." + fp if fp else ""))
        for decimals in (2, 3, 4, 5, 6):
            t = ("%.*f" % (decimals, value)).rstrip("0").rstrip(".")
            if t:
                forms.append(t)
        return unique_sorted(forms)
    return [str(value)]


def sentence_at(text, pos):
    start = 0
    end = len(text)
    for match in SENTENCE_END_RE.finditer(text):
        if match.end() <= pos:
            start = match.end()
        else:
            end = match.start() + 1
            break
    return text[start:end]


def load_receipt_text(rel_path):
    path = REPO / rel_path
    if not path.is_file():
        return None, "missing required receipt: %s" % rel_path
    try:
        return path.read_text(encoding="utf-8"), None
    except OSError as exc:
        return None, "unreadable receipt: %s (%s)" % (rel_path, exc)


def load_receipt_json(rel_path):
    text, err = load_receipt_text(rel_path)
    if err is not None:
        return None, err
    try:
        return json.loads(text), None
    except ValueError as exc:
        return None, "invalid JSON receipt: %s (%s)" % (rel_path, exc)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phase 5B static auditor for paper_v2/main.tex")
    parser.add_argument("--tex", default="paper_v2/main.tex",
                        help="path to the manuscript .tex file")
    parser.add_argument("--bib", default="paper_v2/references.bib",
                        help="path to the BibTeX .bib file")
    parser.add_argument("--json", action="store_true",
                        help="emit a JSON summary instead of text lines")
    parser.add_argument("--log", default=None, metavar="PATH",
                        help="optional LaTeX build log (main.log) for "
                             "log-hygiene checks")
    args = parser.parse_args(argv)

    tex_path = Path(args.tex)
    bib_path = Path(args.bib)
    failures = []
    warnings = []

    if not tex_path.is_file():
        print("error: TeX file not found: %s" % tex_path)
        print("PHASE5B_TEX_AUDIT: FAIL (1)")
        return 1
    tex_raw = tex_path.read_text(encoding="utf-8")
    clean_lines = clean_tex_lines(tex_raw)
    tex_clean = "\n".join(clean_lines)

    # 1. labels and refs ---------------------------------------------------
    labels = [m.group(1).strip() for m in re.finditer(
        r"\\label\s*\{([^{}]*)\}", tex_clean)]
    refs = [m.group(1).strip() for m in re.finditer(
        r"\\(?:ref|eqref|autoref|pageref)\*?\s*\{([^{}]*)\}", tex_clean)]
    label_counts = Counter(labels)
    duplicate_labels = sorted(k for k, v in label_counts.items() if v > 1)
    dangling_refs = sorted(set(refs) - set(labels))
    failures.extend("duplicate label: %s" % x for x in duplicate_labels)
    failures.extend("dangling ref: %s" % x for x in dangling_refs)

    # 2. citations and BibTeX ---------------------------------------------
    cite_keys = []
    for match in re.finditer(
            r"\\[cC]ite[a-zA-Z]*\*?(?:\s*\[[^\]]*\])*\s*\{([^{}]*)\}",
            tex_clean):
        for key in match.group(1).split(","):
            key = key.strip()
            if key:
                cite_keys.append(key)
    bib_keys = []
    bib_error = None
    if not bib_path.is_file():
        bib_error = "missing bib file: %s" % bib_path
        failures.append(bib_error)
    else:
        bib_text = bib_path.read_text(encoding="utf-8")
        for match in re.finditer(r"@(\w+)\s*[{(]\s*([^,\s]+)\s*,", bib_text):
            entry_type = match.group(1).lower()
            if entry_type in ("comment", "string", "preamble"):
                continue
            bib_keys.append(match.group(2))
    bib_counts = Counter(bib_keys)
    duplicate_bib_keys = sorted(k for k, v in bib_counts.items() if v > 1)
    missing_cites = sorted(set(cite_keys) - set(bib_keys))
    uncited_bib = sorted(set(bib_keys) - set(cite_keys))
    failures.extend("duplicate bib key: %s" % x for x in duplicate_bib_keys)
    failures.extend("missing cite key: %s" % x for x in missing_cites)
    if uncited_bib:
        warnings.append("uncited bib entries: %s" % ", ".join(uncited_bib))

    # 3. figures -----------------------------------------------------------
    fig_targets = [m.group(1).strip() for m in re.finditer(
        r"\\includegraphics\*?\s*(?:\[[^\]]*\])?\s*\{([^{}]*)\}", tex_clean)]
    missing_figures = []
    for target in fig_targets:
        resolved = tex_path.resolve().parent / target
        if not resolved.is_file():
            missing_figures.append(target)
    failures.extend("missing figure file: %s" % t for t in missing_figures)
    included_names = {Path(t).name for t in fig_targets}
    missing_stems = [stem for stem in EXPECTED_FIGURE_STEMS
                     if stem + ".pdf" not in included_names]
    failures.extend("required figure stem not included as PDF: %s" % s
                    for s in missing_stems)

    # 4. lexical / marker scan --------------------------------------------
    lexical_violations = []
    for pattern_name, pattern in LEXICAL_PATTERNS:
        for match in pattern.finditer(tex_clean):
            sentence = sentence_at(tex_clean, match.start())
            if NEGATION_RE.search(negation_scope(sentence)) is None:
                line_no = tex_clean.count("\n", 0, match.start()) + 1
                snippet = " ".join(sentence.split())
                if len(snippet) > 120:
                    snippet = snippet[:117] + "..."
                lexical_violations.append(
                    "%s at line %d: '%s' without same-sentence negation: %s"
                    % (pattern_name, line_no, match.group(0), snippet))
    failures.extend("lexical violation: %s" % v for v in lexical_violations)

    marker_violations = []
    for match in MARKER_RE.finditer(tex_clean):
        line_no = tex_clean.count("\n", 0, match.start()) + 1
        marker_violations.append(
            "%s at line %d" % (match.group(0), line_no))
    failures.extend("forbidden marker: %s" % v for v in marker_violations)

    # 4b. main-body internal-jargon scan ----------------------------------
    jargon_occurrences, main_body_cutoff = scan_main_body_jargon(tex_clean)
    failures.extend("main-body internal jargon: %s" % occ
                    for occ in jargon_occurrences)

    # 5. receipt-backed numerical checks ----------------------------------
    checks = []  # (label, ok, detail)

    def add_check(label, ok, detail):
        checks.append((label, bool(ok), detail))

    def check_value(label, value):
        forms = number_forms(value)
        hit = None
        for form in forms:
            if tex_has_token(tex_clean, form):
                hit = form
                break
        if hit is not None:
            add_check(label, True,
                      "receipt value %r matched token %r" % (value, hit))
        else:
            add_check(label, False,
                      "receipt value %r not found in .tex (tried %s)"
                      % (value, forms))

    def check_literal(label, token):
        ok = tex_has_token(tex_clean, token)
        add_check(label, ok,
                  "literal token %r %s" % (token, "found" if ok else "missing"))

    receipt_errors = []
    loaded = {}
    for key, rel_path in RECEIPTS.items():
        if rel_path.endswith(".json"):
            data, err = load_receipt_json(rel_path)
            if err is None and not isinstance(data, dict):
                err = ("receipt %s is not a JSON object (got %s)"
                       % (rel_path, type(data).__name__))
                data = None
        else:
            data, err = load_receipt_text(rel_path)
        if err is not None:
            receipt_errors.append(err)
        else:
            loaded[key] = data
    failures.extend(receipt_errors)

    # Required literal tokens explicitly listed in the dispatch brief.
    for token in REQUIRED_LITERAL_TOKENS:
        check_literal("required literal %s" % token, token)

    # --- latency 10-trial stats ------------------------------------------
    latency = loaded.get("latency")
    if isinstance(latency, dict):
        stats = latency.get("stats")
        if not isinstance(stats, dict):
            receipt_errors.append(
                "latency receipt field stats is not a JSON object (got %s)"
                % type(stats).__name__)
            add_check("latency stats object", False,
                      "latency receipt field stats is not a JSON object "
                      "(got %s)" % type(stats).__name__)
        else:
            for path_name in LATENCY_PATHS:
                entry = stats.get(path_name)
                if not isinstance(entry, dict):
                    receipt_errors.append(
                        "latency receipt stats.%s is not a JSON object "
                        "(got %s)" % (path_name, type(entry).__name__))
                    add_check("latency median %s" % path_name, False,
                              "stats.%s is not a JSON object (got %s)"
                              % (path_name, type(entry).__name__))
                    continue
                if "median" not in entry:
                    receipt_errors.append(
                        "latency receipt missing stats.%s.median" % path_name)
                    add_check("latency median %s" % path_name, False,
                              "stats.%s.median missing" % path_name)
                    continue
                check_value("latency median %s" % path_name, entry["median"])
            for path_name, fields in sorted(LATENCY_DETAIL.items()):
                entry = stats.get(path_name)
                if not isinstance(entry, dict):
                    receipt_errors.append(
                        "latency receipt stats.%s is not a JSON object "
                        "(got %s)" % (path_name, type(entry).__name__))
                    for field in fields:
                        add_check("latency %s.%s" % (path_name, field), False,
                                  "stats.%s is not a JSON object (got %s)"
                                  % (path_name, type(entry).__name__))
                    continue
                for field in fields:
                    if field not in entry:
                        add_check("latency %s.%s" % (path_name, field), False,
                                  "stats.%s.%s missing" % (path_name, field))
                        continue
                    check_value("latency %s.%s" % (path_name, field),
                                entry[field])
            try:
                gbdt_med = stats["tier1_to_t2_gbdt_mtd"]["median"]
                mlp_med = stats["tier1_to_t2_tinymlp"]["median"]
                if gbdt_med:
                    ratio = float(mlp_med) / float(gbdt_med)
                    check_value("latency median ratio (4dp)",
                                round(ratio, 4))
                    check_value("latency median ratio (2dp)",
                                round(ratio, 2))
                else:
                    add_check("latency median ratio", False,
                              "non-positive GBDT median in receipt")
            except (KeyError, TypeError, ValueError,
                    ZeroDivisionError) as exc:
                add_check("latency median ratio", False,
                          "cannot compute ratio from receipt: %s" % exc)
    elif "latency" not in loaded:
        pass  # already recorded as a missing/unreadable receipt

    # --- T4 5+5 stats ----------------------------------------------------
    t4 = loaded.get("t4")
    if isinstance(t4, dict):
        trials = t4.get("trials", [])
        if not isinstance(trials, list):
            receipt_errors.append(
                "t4 receipt field trials is not a JSON list (got %s)"
                % type(trials).__name__)
            add_check("T4 trials list", False,
                      "trials is not a JSON list (got %s)"
                      % type(trials).__name__)
            trials = []
        dict_trials = []
        summaries = {}
        for idx, rec in enumerate(trials):
            if not isinstance(rec, dict):
                receipt_errors.append(
                    "t4 receipt trials[%d] is not a JSON object (got %s)"
                    % (idx, type(rec).__name__))
                add_check("T4 trials[%d] entry" % idx, False,
                          "trial entry is not a JSON object (got %s)"
                          % type(rec).__name__)
                continue
            dict_trials.append((idx, rec))
            summary = rec.get("summary")
            if isinstance(summary, dict):
                summaries[idx] = summary
            else:
                receipt_errors.append(
                    "t4 receipt trials[%d].summary is not a JSON object "
                    "(got %s)" % (idx, type(summary).__name__))
                add_check("T4 trials[%d].summary" % idx, False,
                          "summary is not a JSON object (got %s)"
                          % type(summary).__name__)

        trial5 = None
        trial5_idx = None
        for idx, rec in dict_trials:
            if rec.get("trial") == 5:
                trial5, trial5_idx = rec, idx
                break
        if trial5 is None:
            add_check("T4 trial 5 bytes_sent", False,
                      "trial 5 missing from receipt")
        else:
            summary5 = summaries.get(trial5_idx)
            if summary5 is None:
                add_check("T4 trial 5 bytes_sent", False,
                          "trial 5 summary is not a JSON object")
            elif "bytes_sent" not in summary5:
                add_check("T4 trial 5 bytes_sent", False,
                          "trial 5 summary.bytes_sent missing")
            else:
                check_value("T4 trial 5 bytes_sent",
                            summary5["bytes_sent"])

        if trials:
            completed = [
                (idx, rec, summaries[idx])
                for idx, rec in dict_trials
                if idx in summaries
                and summaries[idx].get("outcome") == "completed"]
            if completed:
                summary_c = completed[0][2]
                if "bytes_sent" in summary_c:
                    check_value("T4 completed bytes_sent",
                                summary_c["bytes_sent"])
                else:
                    add_check("T4 completed bytes_sent", False,
                              "completed trial summary.bytes_sent missing")
            else:
                add_check("T4 completed bytes_sent", False,
                          "no completed trial in receipt")

        stats4 = t4.get("stats")
        if not isinstance(stats4, dict):
            receipt_errors.append(
                "t4 receipt field stats is not a JSON object (got %s)"
                % type(stats4).__name__)
            add_check("T4 receipt stats", False,
                      "t4 receipt field stats is not a JSON object (got %s)"
                      % type(stats4).__name__)
        else:
            try:
                diff = stats4["measured_difference"]["bytes_rx_minus_bidir"]
                check_value("T4 paired diff max", diff["max"])
                check_value("T4 paired diff mean", diff["mean"])
                check_value("T4 bidir egress_bytes median",
                            stats4["bidir"]["metrics"]["egress_bytes_delta"]
                            ["median"])
            except (KeyError, IndexError, TypeError, AttributeError) as exc:
                add_check("T4 receipt fields", False,
                          "cannot read T4 receipt fields: %s" % exc)
    elif "t4" not in loaded:
        pass

    # --- Phase 4C live metrics -------------------------------------------
    live = loaded.get("live")
    if isinstance(live, dict):
        try:
            check_value("live R2 verdict_block_delta",
                        live["r2"]["verdict_block_delta"])
            check_value("live R2 pkts_seen_delta",
                        live["r2"]["pkts_seen_delta"])
            dns = live["r3"]["dns_tunnel_vs_cdn"]
            tun_b = dns["tunnel"]["packets_blocked"]
            tun_s = dns["tunnel"]["packets_seen"]
            cdn_b = dns["cdn"]["packets_blocked"]
            cdn_s = dns["cdn"]["packets_seen"]
            check_literal("live R3 tunnel blocked/seen",
                          "%d/%d" % (tun_b, tun_s))
            check_literal("live R3 CDN blocked/seen",
                          "%d/%d" % (cdn_b, cdn_s))
        except (KeyError, TypeError) as exc:
            add_check("live receipt fields", False,
                      "cannot read live receipt fields: %s" % exc)
    elif "live" not in loaded:
        pass

    # --- Phase 4C rescore -------------------------------------------------
    rescore = loaded.get("rescore")
    if isinstance(rescore, dict):
        try:
            table4 = rescore["table4_flow_cascade_and_operating_curve"]
            headline = table4["headline_cascade"]
            thresholds = headline["thresholds"]
            check_value("rescore tau_05", thresholds["tau_05"])
            check_value("rescore tau_2", thresholds["tau_2"])
            check_value("rescore tau_2_mlp",
                        headline["tau_2_calibration"]["tau_2_mlp"])
            for field in ("flows", "recall", "f1", "fpr", "pr_auc",
                          "clean_non_mawi_fpr"):
                check_value("rescore headline %s" % field, headline[field])
            table6 = rescore["table6_modern_scorecard"]
            holdout = table6["tier1_holdout_metrics"]
            all_stage = float(holdout["offload_benign"])
            eligible = float(holdout["gate1_eligible_stage34"]
                             ["offload_benign"])
            check_literal("Tier-1 all-stage offload percent",
                          "%.2f" % (all_stage * 100.0))
            check_literal("Tier-1 eligible stage-3/4 offload percent",
                          "%.2f" % (eligible * 100.0))
        except (KeyError, TypeError, ValueError) as exc:
            add_check("rescore receipt fields", False,
                      "cannot read rescore receipt fields: %s" % exc)
    elif "rescore" not in loaded:
        pass

    # --- verifier / harness receipt text ----------------------------------
    bpf_text = loaded.get("bpf")
    if isinstance(bpf_text, str):
        programs = {}
        for match in re.finditer(
                r"program\[(\d+)\]:\s+verified insns=(\d+)", bpf_text):
            programs[int(match.group(1))] = int(match.group(2))
        if len(programs) != 6:
            add_check("verifier program table", False,
                      "expected 6 program[i] verified-insns lines, found %d"
                      % len(programs))
        for idx in sorted(programs):
            check_value("verifier program[%d] verified insns" % idx,
                        programs[idx])
        summary = re.search(
            r"==\s*summary:\s*(\d+)\s+checks,\s*(\d+)\s+failures\s*==",
            bpf_text)
        if summary:
            harness_checks = int(summary.group(1))
            harness_failures = int(summary.group(2))
            check_value("harness checks", harness_checks)
            check_literal("harness failure count literal", "%d failures" %
                          harness_failures)
            add_check("harness failures == 0", harness_failures == 0,
                      "receipt reports %d failures" % harness_failures)
        else:
            add_check("harness summary", False,
                      "harness summary line not found in receipt")
    elif "bpf" not in loaded:
        pass

    # --- C vs Python parity receipt text ----------------------------------
    parity_text = loaded.get("cparity")
    if isinstance(parity_text, str):
        total = re.search(
            r"TOTAL comparisons=(\d+)\s+mismatches=(\d+)", parity_text)
        if total:
            comparisons = int(total.group(1))
            mismatches = int(total.group(2))
            check_value("C parity comparisons", comparisons)
            check_literal("C parity mismatch count literal", "%d mismatches" %
                          mismatches)
            add_check("C parity mismatches == 0", mismatches == 0,
                      "receipt reports %d mismatches" % mismatches)
        else:
            add_check("C parity total line", False,
                      "TOTAL comparisons=... mismatches=... not found")
    elif "cparity" not in loaded:
        pass

    # Re-read failures list after receipt checks appended receipt_errors.
    for err in receipt_errors:
        if err not in failures:
            failures.append(err)
    for label, ok, detail in checks:
        if not ok:
            failures.append("numerical check failed: %s (%s)"
                            % (label, detail))

    # 6. optional LaTeX build-log hygiene ---------------------------------
    log_status = "skipped"
    log_metrics = None
    log_error = None
    if args.log is not None:
        (log_metrics, log_failures, log_warnings,
         log_error) = inspect_latex_log(args.log)
        if log_error is not None:
            log_status = "error"
            failures.append("log hygiene: %s" % log_error)
        else:
            log_status = "checked"
            failures.extend(log_failures)
            warnings.extend(log_warnings)

    def log_value(key):
        if log_metrics is None:
            return None
        return log_metrics.get(key)

    passed_checks = sum(1 for _l, ok, _d in checks if ok)
    failed_checks = sum(1 for _l, ok, _d in checks if not ok)

    result = {
        "tex": str(tex_path),
        "bib": str(bib_path),
        "labels": len(labels),
        "unique_labels": len(set(labels)),
        "refs": len(refs),
        "unique_refs": len(set(refs)),
        "duplicate_labels": duplicate_labels,
        "dangling_refs": dangling_refs,
        "cite_keys": len(cite_keys),
        "unique_cite_keys": len(set(cite_keys)),
        "bib_entries": len(bib_keys),
        "duplicate_bib_keys": duplicate_bib_keys,
        "missing_cite_keys": missing_cites,
        "uncited_bib_entries": uncited_bib,
        "includegraphics": len(fig_targets),
        "missing_figures": missing_figures,
        "required_stems_present": len(EXPECTED_FIGURE_STEMS) - len(missing_stems),
        "required_stems_total": len(EXPECTED_FIGURE_STEMS),
        "missing_stems": missing_stems,
        "lexical_violations": lexical_violations,
        "marker_violations": marker_violations,
        "main_body_jargon_count": len(jargon_occurrences),
        "main_body_jargon_occurrences": jargon_occurrences,
        "main_body_cutoff": main_body_cutoff,
        "log_checks": log_status,
        "log_path": str(args.log) if args.log is not None else None,
        "log_error": log_error,
        "log_latex_errors": log_value("latex_errors"),
        "log_undefined_refs_cites": log_value("undefined_refs_cites"),
        "log_overfull_hbox": log_value("overfull_hbox"),
        "log_font_shape_undefined": log_value("font_shape_undefined"),
        "log_underfull_hbox": log_value("underfull_hbox"),
        "log_underfull_hbox_limit": LOG_UNDERFULL_LIMIT,
        "log_total_pages": log_value("total_pages"),
        "log_references_start_page": log_value("references_start_page"),
        "log_references_start_page_limit": LOG_REFERENCES_START_PAGE_LIMIT,
        "log_main_body_pages": log_value("main_body_pages"),
        "receipts_loaded": sorted(loaded.keys()),
        "receipt_errors": receipt_errors,
        "numeric_checks_passed": passed_checks,
        "numeric_checks_failed": failed_checks,
        "numeric_checks": [
            {"label": label, "ok": ok, "detail": detail}
            for label, ok, detail in checks
        ],
        "warnings": warnings,
        "failures": failures,
        "verdict": "PASS" if not failures else "FAIL",
    }

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if not failures else 1

    print("== phase5b static TeX audit ==")
    print("tex: %s" % tex_path)
    print("bib: %s" % bib_path)
    print("-- labels and refs --")
    print("labels: %d (unique %d)" % (len(labels), len(set(labels))))
    print("refs: %d (unique %d)" % (len(refs), len(set(refs))))
    print("duplicate labels (%d): %s" % (len(duplicate_labels),
                                         duplicate_labels))
    print("dangling refs (%d): %s" % (len(dangling_refs), dangling_refs))
    print("-- citations --")
    print("cite keys: %d (unique %d)" % (len(cite_keys), len(set(cite_keys))))
    print("bib entries: %d" % len(bib_keys))
    print("missing cite keys (%d): %s" % (len(missing_cites), missing_cites))
    print("uncited bib entries (%d): %s" % (len(uncited_bib), uncited_bib))
    print("duplicate bib keys (%d): %s" % (len(duplicate_bib_keys),
                                           duplicate_bib_keys))
    print("-- figures --")
    print("includegraphics: %d" % len(fig_targets))
    print("missing figure files (%d): %s" % (len(missing_figures),
                                             missing_figures))
    print("required figure stems present: %d/%d"
          % (len(EXPECTED_FIGURE_STEMS) - len(missing_stems),
             len(EXPECTED_FIGURE_STEMS)))
    if missing_stems:
        print("missing required figure stems (%d): %s"
              % (len(missing_stems), missing_stems))
    print("-- lexical --")
    print("lexical violations (%d): %s" % (len(lexical_violations),
                                           lexical_violations))
    print("forbidden markers (%d): %s" % (len(marker_violations),
                                          marker_violations))
    print("-- main-body internal jargon --")
    print("main_body_jargon_occurrences (%d): %s"
          % (len(jargon_occurrences), jargon_occurrences))
    print("main_body_cutoff: %s" % main_body_cutoff)
    print("-- receipts --")
    print("required receipts readable: %d/%d"
          % (len(loaded), len(RECEIPTS)))
    if receipt_errors:
        print("receipt errors (%d): %s" % (len(receipt_errors),
                                           receipt_errors))
    print("-- numerical tokens --")
    for label, ok, detail in checks:
        print("[%s] %s: %s" % ("PASS" if ok else "FAIL", label, detail))
    print("numeric token checks: %d passed, %d failed"
          % (passed_checks, failed_checks))
    for warning in warnings:
        print("warning: %s" % warning)
    print("-- log hygiene --")
    if log_status == "skipped":
        print("log_checks: skipped")
    elif log_status == "error":
        print("log_checks: error")
        print("log_error: %s" % log_error)
    else:
        print("log_checks: checked")
        print("log_file: %s" % args.log)
        print("latex_errors=%d (limit 0)"
              % log_metrics["latex_errors"])
        print("undefined_refs_cites=%d (limit 0)"
              % log_metrics["undefined_refs_cites"])
        print("overfull_hbox=%d (limit 0)"
              % log_metrics["overfull_hbox"])
        print("font_shape_undefined=%d (limit 0)"
              % log_metrics["font_shape_undefined"])
        print("underfull_hbox=%d (limit <=%d)"
              % (log_metrics["underfull_hbox"], LOG_UNDERFULL_LIMIT))
        print("total_pages=%s" % log_metrics["total_pages"])
        print("references_start_page=%s (limit <=%d)"
              % (log_metrics["references_start_page"],
                 LOG_REFERENCES_START_PAGE_LIMIT))
        print("main_body_pages=%s" % log_metrics["main_body_pages"])
    print("-- summary --")
    print("failures: %d" % len(failures))
    if failures:
        print("PHASE5B_TEX_AUDIT: FAIL (%d)" % len(failures))
        return 1
    print("PHASE5B_TEX_AUDIT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
