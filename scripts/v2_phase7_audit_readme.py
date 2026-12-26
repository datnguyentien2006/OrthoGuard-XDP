#!/usr/bin/env python3
"""Phase 7 deterministic, read-only static auditor for README.md.

Standalone CLI (stdlib only, ASCII output, deterministic):

    python3 scripts/v2_phase7_audit_readme.py [--readme README.md]
        [--link-root DIR] [--json]

Checks (exit 0 iff every check passes, no file is modified):
  1. README readable, LF-only (zero \\r bytes), and below 1,000,000 bytes.
  2. Relative Markdown links/images resolve to existing regular files under
     --link-root (external URLs, mailto:, data:, //, #anchors skipped).
  3. Anti-Paperware lexical scan (line-rate, Mpps, native NIC, bulletproof,
     unbreakable, silver bullet) allowed only when the containing clause or
     table cell (bounded by ';' and '|') has an explicit negation. Abbreviation
     periods (e.g., i.e., vs., etc.) do not end sentences. The verbatim frozen
     v1 provenance phrase "too slow to drop at line rate" is narrowly exempt
     inside the content-marked legacy <details> block, whose bytes are pinned
     by SHA-256.
  4. Headline numbers checked against receipts read at runtime under
     docs/receipts/v2/ (latency 10-trial JSON, verifier/harness receipt,
     C-parity receipt, T4 5+5 JSON, live red-team metrics JSON, Phase 5
     manifest, Phase 6 LaTeX build + audit receipts): 0 drift required,
     including green receipt verdict markers.
  5. Eight legacy v1 cross-layer audit tokens present somewhere in README.

No build, test, NetNS, XDP or git command is run.
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

LATENCY_REL = "docs/receipts/v2/phase5/latency-10trial-stats.json"
T4_REL = "docs/receipts/v2/phase5/t4-5trial-stats.json"
LIVE_REL = "docs/receipts/v2/phase4c/live-redteam-metrics.json"
BPF_REL = "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt"
PARITY_REL = "docs/receipts/v2/phase4c/c-parity-receipt.txt"
MANIFEST_REL = "docs/receipts/v2/phase5/paper-numbers-manifest.md"
LATEX_BUILD_REL = "docs/receipts/v2/phase6/latex-build-receipt.txt"
TEX_AUDIT_REL = "docs/receipts/v2/phase6/tex-audit-receipt.txt"

LATENCY_PATHS = (
    "entry_cached_drop",
    "entry_cached_pass(amortized)",
    "tier05",
    "tier1_clear_benign",
    "tier1_to_t2_gbdt_mtd",
    "tier1_to_t2_tinymlp",
    "tc_egress",
)

# Manifest tokens literally present in
# docs/receipts/v2/phase5/paper-numbers-manifest.md (Tier-2 B2/B4 table and
# salt-unaware ROC-AUC lines). Tokens listed in the dispatch brief that are
# absent from that manifest are deliberately NOT sourced from it here:
# "0.16%", "16.67%", "18,408", "8,109", "10,299", "9,030", "9,110",
# "8,410", "190,713", "0.00136", "102,810", "85,097", "187,907".
MANIFEST_REQUIRED_TOKENS = (
    "1,021,190", "180/180", "706,659", "102,310", "205,608", "3,200,000",
    "0.979616", "0.969103", "0.648641", "0.784707", "0.031073", "0.996316",
    "0.625780", "0.029350", "0.103628", "0.870000", "0.875000", "0.580219",
    "0.003138", "0.821125", "0.98015", "0.455431", "0.001621", "0.166667",
    "6.8e-05", "0.2479", "6e-06", "0.219178", "0.1538", "73/67", "540",
    "24/24", "0/24", "61/61", "69/68", "214/214", "0.610890", "5/6",
    "0.863333", "0.951675", "0.92419",
)

# Also verified present in README.md (and in phase 4b1/phase 5 receipts:
# rescore-receipt.txt records 43/258 and n_benign 26524; errata-rescore JSON
# records the 24:13:13 weights) but NOT literal strings in the Phase 5
# manifest, so they are checked as README literals without a manifest source.
README_REQUIRED_LITERAL_TOKENS = ("24:13:13", "43/26,524", "43/258")

LEGACY_CROSS_LAYER_TOKENS = (
    "0.0083", "176683", "44872", "0.9130", "104729", "400.2", "422.9",
    "458.2",
)

# Frozen v1 provenance block, identified by content markers (not line
# numbers). It is accepted only for the verbatim legacy trade-off phrase and
# its exact bytes are pinned by SHA-256.
LEGACY_BLOCK_MARKER = (
    "<summary>OrthoGuard-XDP v1 README (frozen historical record")
LEGACY_EXEMPT_PHRASE = "too slow to drop at line rate"
LEGACY_BLOCK_SHA256 = (
    "ed2c8e2effa12881198d5934216396c07f71587488fe9727e5462ba6172e338e")

SENTENCE_END_RE = re.compile(r"[.!?](?=\s|[})\]]|$)")
PARAGRAPH_BREAK_RE = re.compile(r"\n[ \t]*\n")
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
    ("silver bullet", re.compile(r"silver\s+bullet", re.IGNORECASE)),
)

LINK_RE = re.compile(
    r"(!?)\[([^\]]*)\]\(\s*(<[^>]*>|[^)\s]+)"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)"
)

MAX_README_BYTES = 1_000_000


def number_forms(value):
    """Candidate decimal strings for a numeric value as printed in README."""
    forms = []
    if isinstance(value, bool) or value is None:
        return forms
    if isinstance(value, int):
        forms.extend([str(value), "{:,}".format(value)])
        return sorted(set(forms))
    if isinstance(value, float):
        if value.is_integer():
            iv = int(value)
            forms.extend([str(value), str(iv), "{:,}".format(iv)])
            return sorted(set(forms))
        forms.append(repr(value))
        negative = value < 0
        magnitude = -value if negative else value
        sign = "-" if negative else ""
        s = ("%.10f" % magnitude).rstrip("0").rstrip(".")
        if s and s != "0":
            if "." in s:
                ip, fp = s.split(".", 1)
            else:
                ip, fp = s, ""
            try:
                ipc = "{:,}".format(int(ip))
            except ValueError:
                ipc = ip
            forms.append(sign + ipc + ("." + fp if fp else ""))
        for decimals in (2, 3, 4, 5, 6):
            t = ("%.*f" % (decimals, magnitude)).rstrip("0").rstrip(".")
            if not t or t == "0":
                continue
            approx = float(t)
            if abs(approx - magnitude) > 10.0 ** (-decimals):
                continue
            forms.append(sign + t)
        return sorted(set(forms))
    return [str(value)]


_TOKEN_RE_CACHE = {}


def token_pattern(token):
    pattern = _TOKEN_RE_CACHE.get(token)
    if pattern is None:
        escaped = re.escape(token)
        if token.startswith("-"):
            left = r"(?<![0-9A-Za-z_.])"
        else:
            left = r"(?<![0-9A-Za-z_.\-])"
        pattern = re.compile(
            left + r"(?<!\d,)" + escaped
            + r"(?![0-9A-Za-z_])(?!\.[0-9])(?!,[0-9])")
        _TOKEN_RE_CACHE[token] = pattern
    return pattern


def token_variants(token):
    variants = [token]
    if re.fullmatch(r"-?\d{1,3}(?:,\d{3})+(?:\.\d+)?", token):
        variants.append(token.replace(",", ""))
    elif re.fullmatch(r"-?\d{4,}(?:\.\d+)?", token):
        sign = "-" if token.startswith("-") else ""
        body = token[1:] if sign else token
        ip, dot, frac = body.partition(".")
        try:
            variants.append(
                sign + "{:,}".format(int(ip)) + (dot + frac if dot else ""))
        except ValueError:
            pass
    return list(dict.fromkeys(variants))


def has_token(text, token):
    for variant in token_variants(token):
        if token_pattern(variant).search(text):
            return True
    return False


def legacy_block_span(text):
    """Return (start, end) of the frozen v1 <details> block, or None.

    Located by content markers (the v1 README summary line), never by
    hardcoded line numbers; nested <details> tags are balanced.
    """
    marker_pos = text.find(LEGACY_BLOCK_MARKER)
    if marker_pos < 0:
        return None
    start = text.rfind("<details>", 0, marker_pos)
    if start < 0:
        return None
    depth = 0
    for match in re.finditer(r"<details\b[^>]*>|</details\s*>", text[start:]):
        if match.group(0).startswith("</"):
            depth -= 1
            if depth == 0:
                return start, start + match.end()
        else:
            depth += 1
    return None


def _is_abbrev_period(text, dot_pos):
    prefix = text[max(0, dot_pos - 8):dot_pos].lower()
    return re.search(r"(?:^|[^a-z])(?:e\.g|i\.e|vs|etc)$", prefix) is not None


def sentence_span(text, pos):
    """Character span of the sentence containing pos.

    Abbreviation periods (e.g., i.e., vs., etc.) are not sentence ends.
    Paragraph breaks also bound sentences.
    """
    start = 0
    end = len(text)
    for match in SENTENCE_END_RE.finditer(text):
        if (text[match.start()] == "."
                and _is_abbrev_period(text, match.start())):
            continue
        if match.end() <= pos:
            if match.end() > start:
                start = match.end()
        else:
            end = match.end()
            break
    for match in PARAGRAPH_BREAK_RE.finditer(text):
        if match.end() <= pos:
            if match.end() > start:
                start = match.end()
        elif match.start() >= pos:
            if match.start() < end:
                end = match.start()
            break
        else:
            if match.start() < end:
                end = match.start()
            break
    return start, end


def sentence_at(text, pos):
    """Containing sentence (paragraph breaks also bound sentences)."""
    start, end = sentence_span(text, pos)
    return text[start:end]


def clause_at(text, pos):
    """Containing clause/cell: sentence bounded by ';' or '|'."""
    start, end = sentence_span(text, pos)
    clause_start = start
    clause_end = end
    for match in re.finditer(r"[;|]", text[start:end]):
        absolute = start + match.start()
        if absolute < pos:
            clause_start = start + match.end()
        else:
            clause_end = absolute
            break
    return text[clause_start:clause_end]


def scan_lexical(text):
    violations = []
    legacy_span = legacy_block_span(text)
    for pattern_name, pattern in LEXICAL_PATTERNS:
        for match in pattern.finditer(text):
            clause = clause_at(text, match.start())
            if NEGATION_RE.search(clause) is not None:
                continue
            if (legacy_span is not None
                    and legacy_span[0] <= match.start() < legacy_span[1]
                    and LEGACY_EXEMPT_PHRASE in " ".join(
                        clause.lower().split())):
                # Narrow, documented exemption: the verbatim frozen v1
                # trade-off cell is quoted historical provenance only.
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            snippet = " ".join(clause.split())
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            violations.append(
                "%s at line %d: '%s' without same-clause negation: %s"
                % (pattern_name, line_no, match.group(0), snippet))
    return violations


def is_external_target(target):
    lowered = target.lower()
    return (
        not target
        or lowered.startswith(("http://", "https://", "mailto:", "data:"))
        or lowered.startswith("//")
        or lowered.startswith("#")
    )


def scan_links_and_images(text, link_root):
    relative_links = []
    relative_images = []
    broken = []
    root = link_root.resolve()
    for match in LINK_RE.finditer(text):
        is_image = match.group(1) == "!"
        raw_target = match.group(3).strip()
        if raw_target.startswith("<") and raw_target.endswith(">"):
            raw_target = raw_target[1:-1].strip()
        if is_external_target(raw_target):
            continue
        cleaned = raw_target.split("#", 1)[0].split("?", 1)[0]
        decoded = urllib.parse.unquote(cleaned)
        if not decoded:
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        if is_image:
            relative_images.append(raw_target)
        else:
            relative_links.append(raw_target)
        if re.match(r"^(?:[/\\]|[A-Za-z]:[\\/])", decoded):
            broken.append("line %d: %s" % (line_no, raw_target))
            continue
        try:
            resolved = (root / decoded).resolve()
            exists = (resolved.is_relative_to(root)
                      and resolved.is_file())
        except (OSError, ValueError):
            exists = False
        if not exists:
            broken.append("line %d: %s" % (line_no, raw_target))
    return relative_links, relative_images, broken


def load_receipt_text(rel_path):
    path = REPO / rel_path
    if not path.is_file():
        return None, "missing required receipt: %s" % rel_path
    try:
        return path.read_text(encoding="utf-8"), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, "unreadable receipt: %s (%s)" % (rel_path, exc)


def load_receipt_json(rel_path):
    text, err = load_receipt_text(rel_path)
    if err is not None:
        return None, err
    try:
        data = json.loads(text)
    except ValueError as exc:
        return None, "invalid JSON receipt: %s (%s)" % (rel_path, exc)
    if not isinstance(data, dict):
        return None, ("receipt %s is not a JSON object (got %s)"
                      % (rel_path, type(data).__name__))
    return data, None


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phase 7 static auditor for README.md")
    parser.add_argument("--readme", default=None,
                        help="path to README.md (default: repo README.md)")
    parser.add_argument("--link-root", default=None,
                        help="directory for resolving relative links "
                             "(default: parent directory of README)")
    parser.add_argument("--json", action="store_true",
                        help="emit one JSON object instead of text")
    args = parser.parse_args(argv)

    if args.readme is None:
        readme_path = REPO / "README.md"
    else:
        readme_path = Path(args.readme)
    link_root = (Path(args.link_root) if args.link_root is not None
                 else readme_path.resolve().parent)

    failures = []
    checks = []

    def add_check(label, expected, ok, detail="",
                  source_missing=None, source_rel=None):
        checks.append({
            "label": label,
            "expected": expected,
            "ok": bool(ok),
            "detail": detail,
            "source_missing": source_missing,
            "source_rel": source_rel,
        })

    def add_literal_check(label, token, source_rel=None, source_text=None):
        if (source_text is not None and source_rel is not None
                and token not in source_text):
            add_check(
                label, token, False, "token absent from source",
                source_missing="%s: expected token %s not found in source %s"
                % (label, token, source_rel),
                source_rel=source_rel)
            return
        ok = has_token(readme_text, token)
        add_check(label, token, ok,
                  "token %r %s" % (token, "found" if ok else "missing"))

    def add_value_check(label, value):
        forms = number_forms(value)
        if not forms:
            add_check(label, str(value), False,
                      "non-numeric receipt value: %r" % (value,))
            return
        hit = next((f for f in forms if has_token(readme_text, f)), None)
        ok = hit is not None
        expected = forms[0]
        add_check(label, expected, ok,
                  "receipt value %r %s"
                  % (value, ("matched %r" % hit) if ok else
                     "missing (tried %s)" % forms))

    def add_context_check(label, expected, pattern):
        try:
            ok = re.search(pattern, readme_text) is not None
        except re.error as exc:
            add_check(label, expected, False,
                      "invalid context pattern: %s" % exc)
            return
        add_check(label, expected, ok,
                  "context %s" % ("matched" if ok else "missing"))

    # Read README ----------------------------------------------------------
    readme_text = ""
    readme_bytes = 0
    cr_bytes = 0
    relative_links = []
    relative_images = []
    broken_links = []
    lexical_violations = []
    legacy_missing = []
    readme_error = None

    if not readme_path.is_file():
        readme_error = "README file not found: %s" % readme_path
    else:
        try:
            raw = readme_path.read_bytes()
        except OSError as exc:
            readme_error = "README unreadable: %s (%s)" % (readme_path, exc)
        else:
            readme_bytes = len(raw)
            cr_bytes = raw.count(b"\r")
            readme_text = raw.decode("utf-8", errors="replace")

    if readme_error is not None:
        failures.append(readme_error)
        if args.json:
            print(json.dumps({
                "verdict": "FAIL",
                "readme": str(readme_path),
                "readme_bytes": 0,
                "cr_bytes": 0,
                "relative_link_count": 0,
                "relative_link_unique_count": 0,
                "relative_image_count": 0,
                "broken_links": [],
                "lexical_violations": [],
                "number_checks_passed": 0,
                "number_checks_failed": 0,
                "number_checks_total": 0,
                "drift": [],
                "legacy_tokens_present": 0,
                "legacy_tokens_missing": list(LEGACY_CROSS_LAYER_TOKENS),
                "number_checks": [],
                "failures": failures,
            }, indent=2, sort_keys=True))
            return 1
        print("== phase7 README audit ==")
        print("readme: %s" % readme_path)
        print("error: %s" % readme_error)
        print("readme_bytes: 0")
        print("cr_bytes: 0")
        print("-- links and images --")
        print("relative links: 0 (unique 0)")
        print("relative images: 0")
        print("broken links (0): []")
        print("-- lexical (Anti-Paperware) --")
        print("lexical violations (0): []")
        print("-- headline numbers vs receipts --")
        print("number checks: 0 passed, 0 failed")
        print("drift (0): []")
        print("-- legacy cross-layer tokens --")
        print("legacy tokens present (0/8): %s"
              % list(LEGACY_CROSS_LAYER_TOKENS))
        print("-- summary --")
        print("failures: %d" % len(failures))
        print("PHASE7_README_AUDIT: FAIL (%d)" % len(failures))
        return 1

    # 1. LF-only and size --------------------------------------------------
    if cr_bytes > 0:
        failures.append(
            "README is not LF-only: cr_bytes=%d (expected 0)" % cr_bytes)
    if readme_bytes >= MAX_README_BYTES:
        failures.append(
            "README too large: readme_bytes=%d (limit < %d)"
            % (readme_bytes, MAX_README_BYTES))

    # 2. Relative links and images ----------------------------------------
    relative_links, relative_images, broken_links = scan_links_and_images(
        readme_text, link_root)
    failures.extend("broken link: %s" % item for item in broken_links)

    # 3. Lexical scan ------------------------------------------------------
    lexical_violations = scan_lexical(readme_text)
    failures.extend("lexical violation: %s" % item
                    for item in lexical_violations)
    legacy_span = legacy_block_span(readme_text)
    if legacy_span is not None:
        legacy_block = readme_text[legacy_span[0]:legacy_span[1]]
        legacy_sha = hashlib.sha256(
            legacy_block.encode("utf-8")).hexdigest()
        if legacy_sha != LEGACY_BLOCK_SHA256:
            failures.append(
                "legacy v1 block hash mismatch: expected %s got %s"
                % (LEGACY_BLOCK_SHA256, legacy_sha))

    # 4. Headline numbers vs receipts -------------------------------------
    latency, err = load_receipt_json(LATENCY_REL)
    if err is not None:
        failures.append(err)
    else:
        stats = latency.get("stats")
        if not isinstance(stats, dict):
            failures.append(
                "latency receipt field stats is not a JSON object (got %s)"
                % type(stats).__name__)
        else:
            for path_name in LATENCY_PATHS:
                entry = stats.get(path_name)
                if not isinstance(entry, dict):
                    add_check("latency %s" % path_name, "n/a", False,
                              "stats.%s is not a JSON object (got %s)"
                              % (path_name, type(entry).__name__))
                    continue
                for field in ("median", "iqr"):
                    if field not in entry:
                        add_check("latency %s %s" % (path_name, field),
                                  "n/a", False,
                                  "stats.%s.%s missing" % (path_name, field))
                    else:
                        add_value_check(
                            "latency %s %s" % (path_name, field),
                            entry[field])
            try:
                gbdt_med = stats["tier1_to_t2_gbdt_mtd"]["median"]
                mlp_med = stats["tier1_to_t2_tinymlp"]["median"]
                ratio = float(mlp_med) / float(gbdt_med)
                add_literal_check("latency speedup ratio (4dp)",
                                  str(round(ratio, 4)))
                add_literal_check("latency speedup ratio (2dp)",
                                  str(round(ratio, 2)))
            except (KeyError, TypeError, ValueError,
                    ZeroDivisionError) as exc:
                add_check("latency speedup ratio", "n/a", False,
                          "cannot compute ratio: %s" % exc)

    bpf_text, err = load_receipt_text(BPF_REL)
    if err is not None:
        failures.append(err)
    else:
        processed = [int(m.group(1)) for m in re.finditer(
            r"processed\s+(\d+)\s+insns", bpf_text)]
        if len(processed) != 6:
            add_check("verifier processed instruction lines",
                      "6 program lines", False,
                      "found %d processed-instruction lines" % len(processed))
        for idx, value in enumerate(processed):
            add_literal_check(
                "verifier program[%d] processed insns" % idx,
                "{:,}".format(value))
        summary = re.search(
            r"summary:\s*(\d+)\s+checks,\s*(\d+)\s+failures", bpf_text)
        if summary:
            harness_checks = int(summary.group(1))
            harness_failures = int(summary.group(2))
            add_literal_check("BPF harness checks",
                              "{:,}".format(harness_checks))
            add_literal_check("BPF harness failures",
                              "%d failures" % harness_failures)
        else:
            add_check("BPF harness summary", "N checks, M failures", False,
                      "harness summary line not found")
        harness_green = (
            summary is not None and summary.group(2) == "0"
            and "HARNESS: PASS" in bpf_text)
        add_check("BPF harness receipt verdict",
                  "0 failures + HARNESS: PASS", harness_green,
                  "receipt verdict %s" % ("green" if harness_green
                                          else "missing/non-zero"))

    parity_text, err = load_receipt_text(PARITY_REL)
    if err is not None:
        failures.append(err)
    else:
        total = re.search(
            r"TOTAL\s+comparisons=(\d+)\s+mismatches=(\d+)", parity_text)
        if total:
            comparisons = int(total.group(1))
            mismatches = int(total.group(2))
            add_literal_check("C parity comparisons",
                              "{:,}".format(comparisons))
            add_literal_check("C parity mismatches",
                              "mismatches=%d" % mismatches)
        else:
            add_check("C parity total line", "TOTAL comparisons", False,
                      "TOTAL comparisons=... mismatches=... not found")
        parity_green = (
            total is not None and total.group(2) == "0"
            and "C_PARITY: PASS" in parity_text)
        add_check("C parity receipt verdict",
                  "mismatches=0 + C_PARITY: PASS", parity_green,
                  "receipt verdict %s" % ("green" if parity_green
                                          else "missing/non-zero"))

    t4, err = load_receipt_json(T4_REL)
    if err is not None:
        failures.append(err)
    else:
        thresholds = t4.get("shipped_thresholds")
        if isinstance(thresholds, dict):
            for key in ("tau_05", "tau_2", "tau_2_mlp"):
                if key in thresholds:
                    add_literal_check(
                        "T4 shipped_thresholds %s" % key,
                        str(thresholds[key]))
                else:
                    add_check("T4 shipped_thresholds %s" % key, "n/a", False,
                              "shipped_thresholds.%s missing" % key)
        else:
            add_check("T4 shipped_thresholds", "n/a", False,
                      "shipped_thresholds is not a JSON object")
        stats4 = t4.get("stats")
        method4 = t4.get("method")
        if isinstance(stats4, dict):
            trials_per_mode = (method4.get("trials_per_mode")
                               if isinstance(method4, dict) else None)
            for mode, label in (("bidir", "T4 bidir completed fraction"),
                                ("rx_only", "T4 rx-only completed fraction")):
                node = stats4.get(mode)
                count = (node.get("completed_count")
                         if isinstance(node, dict) else None)
                if isinstance(count, int) and isinstance(
                        trials_per_mode, int):
                    add_literal_check(
                        label, "%d/%d" % (count, trials_per_mode))
                else:
                    add_check(label, "n/a", False,
                              "cannot read %s.completed_count/trials_per_mode"
                              % mode)
            diff = (stats4.get("measured_difference", {}).get(
                "bytes_rx_minus_bidir")
                if isinstance(stats4.get("measured_difference"), dict)
                else None)
            if isinstance(diff, dict):
                if "median" in diff:
                    med_forms = number_forms(diff["median"])
                    med_alt = "|".join(re.escape(f) for f in med_forms)
                    add_context_check(
                        "T4 paired diff median",
                        "median %s B" % (med_forms[0] if med_forms else
                                         diff["median"]),
                        r"median\s+`?(?:%s)\s+B\b" % med_alt)
                else:
                    add_check("T4 paired diff median", "n/a", False,
                              "median missing")
                for field in ("mean", "max"):
                    if field in diff:
                        add_value_check("T4 paired diff %s" % field,
                                        diff[field])
                    else:
                        add_check("T4 paired diff %s" % field, "n/a", False,
                                  "%s missing" % field)
            else:
                add_check("T4 paired diff", "n/a", False,
                          "measured_difference.bytes_rx_minus_bidir missing")
        else:
            add_check("T4 stats", "n/a", False,
                      "stats is not a JSON object")
        trials = t4.get("trials")
        if isinstance(trials, list):
            completed = None
            stopped = None
            for trial in trials:
                if not isinstance(trial, dict):
                    continue
                summary = trial.get("summary")
                if not isinstance(summary, dict):
                    continue
                if (completed is None
                        and summary.get("outcome") == "completed"):
                    completed = summary
                if (stopped is None
                        and summary.get("outcome") == "stopped_at_ping"):
                    stopped = summary
            if completed is not None:
                rows = completed.get("rows_sent")
                byte_count = completed.get("bytes_sent")
                if isinstance(rows, int):
                    add_context_check(
                        "T4 completed trial rows", "%d rows" % rows,
                        r"\b%d\b[^A-Za-z0-9\n]{0,4}rows?\b" % rows)
                else:
                    add_check("T4 completed trial rows", "n/a", False,
                              "rows_sent missing")
                if isinstance(byte_count, int):
                    add_literal_check("T4 completed trial bytes",
                                      "{:,}".format(byte_count))
                else:
                    add_check("T4 completed trial bytes", "n/a", False,
                              "bytes_sent missing")
            else:
                add_check("T4 completed trial", "n/a", False,
                          "no completed trial found")
            if stopped is not None:
                rows = stopped.get("rows_sent")
                byte_count = stopped.get("bytes_sent")
                blocked = stopped.get("verdict_block_delta")
                if isinstance(rows, int):
                    add_context_check(
                        "T4 stopped trial rows", "%d rows" % rows,
                        r"\b%d\b[^A-Za-z0-9\n]{0,4}rows?\b" % rows)
                else:
                    add_check("T4 stopped trial rows", "n/a", False,
                              "rows_sent missing")
                if isinstance(byte_count, int):
                    add_literal_check("T4 stopped trial bytes",
                                      "{:,}".format(byte_count))
                else:
                    add_check("T4 stopped trial bytes", "n/a", False,
                              "bytes_sent missing")
                if isinstance(blocked, int):
                    add_context_check(
                        "T4 stopped trial block", "%d blocked" % blocked,
                        r"(?:block(?:ed)?\s+`?%d\b|"
                        r"\b%d\b[^A-Za-z0-9\n]{0,4}block(?:ed)?\b)"
                        % (blocked, blocked))
                else:
                    add_check("T4 stopped trial block", "n/a", False,
                              "verdict_block_delta missing")
            else:
                add_check("T4 stopped trial", "n/a", False,
                          "no stopped_at_ping trial found")
        else:
            add_check("T4 trials", "n/a", False,
                      "trials is not a JSON list")

    live, err = load_receipt_json(LIVE_REL)
    if err is not None:
        failures.append(err)
    else:
        try:
            r2 = live["r2"]
            add_literal_check("live R2 verdict_block_delta",
                              "{:,}".format(int(r2["verdict_block_delta"])))
            add_literal_check("live R2 pkts_seen_delta",
                              "{:,}".format(int(r2["pkts_seen_delta"])))
            drop = int(r2["egress_drop_delta"])
            add_context_check(
                "live R2 egress_drop_delta", "%d drops" % drop,
                r"\b%d\b[^A-Za-z0-9\n]{0,4}drops?\b" % drop)
        except (KeyError, TypeError, ValueError) as exc:
            add_check("live R2 fields", "n/a", False,
                      "cannot read live R2 fields: %s" % exc)
        try:
            dns = live["r3"]["dns_tunnel_vs_cdn"]
            for mode, label in (("tunnel", "live R3 DNS tunnel blocked/seen"),
                                ("cdn", "live R3 CDN blocked/seen")):
                node = dns[mode]
                blocked = int(node["packets_blocked"])
                seen = int(node["packets_seen"])
                add_literal_check(label, "%d/%d" % (blocked, seen))
        except (KeyError, TypeError, ValueError) as exc:
            add_check("live R3 DNS fields", "n/a", False,
                      "cannot read live R3 DNS fields: %s" % exc)
        try:
            block4 = int(live["r4"]["verdict_block_delta"])
            add_context_check(
                "live R4 verdict_block_delta", "block %d" % block4,
                r"(?:block(?:ed)?\s+`?%d\b|"
                r"\b%d\b[^A-Za-z0-9\n]{0,4}block(?:ed)?\b)"
                % (block4, block4))
        except (KeyError, TypeError, ValueError) as exc:
            add_check("live R4 fields", "n/a", False,
                      "cannot read live R4 fields: %s" % exc)
        try:
            salt = live["r5"]["new_salt"]
            if isinstance(salt, int) and not isinstance(salt, bool):
                salt_token = "0x%x" % salt
            elif isinstance(salt, str):
                salt_token = (salt if salt.lower().startswith("0x")
                              else "0x%s" % salt)
            else:
                raise ValueError("unexpected new_salt type")
            add_literal_check("live R5 new_salt", salt_token)
        except (KeyError, TypeError, ValueError) as exc:
            add_check("live R5 new_salt", "n/a", False,
                      "cannot read live R5 new_salt: %s" % exc)

    manifest_text, err = load_receipt_text(MANIFEST_REL)
    if err is not None:
        failures.append(err)
    else:
        for token in MANIFEST_REQUIRED_TOKENS:
            add_literal_check("manifest token %s" % token, token,
                              source_rel=MANIFEST_REL,
                              source_text=manifest_text)
    for token in README_REQUIRED_LITERAL_TOKENS:
        add_literal_check("README literal %s" % token, token)

    build_text, err = load_receipt_text(LATEX_BUILD_REL)
    if err is not None:
        failures.append(err)
    else:
        build_green = (
            re.search(r"(?m)^rc:\s*0\s*$", build_text) is not None
            and "errors=0" in build_text
            and "undefined_ref_or_cite=0" in build_text
            and "overfull_hbox=0" in build_text
            and "font_shape_undefined=0" in build_text)
        add_check("phase6 build receipt verdict",
                  "rc: 0 + errors=0 + undefined_ref_or_cite=0 + "
                  "overfull_hbox=0 + font_shape_undefined=0", build_green,
                  "receipt verdict %s" % ("green" if build_green
                                          else "missing/non-zero"))
        pdf = re.search(r"main\.pdf:\s*(\d+)\s+bytes", build_text)
        if pdf:
            add_literal_check("phase6 main.pdf bytes",
                              "{:,}".format(int(pdf.group(1))))
        else:
            add_check("phase6 main.pdf bytes", "n/a", False,
                      "main.pdf bytes line not found")
        sha = re.search(r"sha256=([0-9a-fA-F]{64})", build_text)
        if sha:
            add_literal_check("phase6 main.pdf sha256", sha.group(1))
        else:
            add_check("phase6 main.pdf sha256", "n/a", False,
                      "sha256 line not found")
        pages = re.search(r"pages=(\d+)", build_text)
        if pages:
            add_literal_check("phase6 total pages",
                              "%d pages" % int(pages.group(1)))
        else:
            add_check("phase6 total pages", "n/a", False,
                      "pages=N not found")
        marker = re.search(r"PHASE6_REFERENCES_START_PAGE:\s*(\d+)",
                           build_text)
        if marker:
            add_literal_check(
                "phase6 references start page",
                "PHASE6_REFERENCES_START_PAGE: %d" % int(marker.group(1)))
        else:
            add_check("phase6 references start page", "n/a", False,
                      "PHASE6_REFERENCES_START_PAGE marker not found")

    audit_text, err = load_receipt_text(TEX_AUDIT_REL)
    if err is not None:
        failures.append(err)
    else:
        numeric = re.search(
            r"numeric token checks:\s*(\d+)\s+passed,\s*(\d+)\s+failed",
            audit_text)
        if numeric:
            passed = int(numeric.group(1))
            failed = int(numeric.group(2))
            add_literal_check("phase6 paper audit numeric tokens",
                              "%d/%d" % (passed, passed + failed))
        else:
            add_check("phase6 paper audit numeric tokens", "n/a", False,
                      "numeric token checks summary not found")
        audit_green = (
            numeric is not None and numeric.group(2) == "0"
            and "PHASE5B_TEX_AUDIT: PASS" in audit_text)
        add_check("phase6 paper audit receipt verdict",
                  "0 failed + PHASE5B_TEX_AUDIT: PASS", audit_green,
                  "receipt verdict %s" % ("green" if audit_green
                                          else "missing/non-zero"))

    # 5. Legacy cross-layer tokens ----------------------------------------
    legacy_missing = [token for token in LEGACY_CROSS_LAYER_TOKENS
                      if not has_token(readme_text, token)]
    failures.extend("missing legacy cross-layer token: %s" % token
                    for token in legacy_missing)

    failed_checks = [c for c in checks if not c["ok"]]
    drift = []
    for check in failed_checks:
        if check["source_missing"]:
            drift.append(check["source_missing"])
        else:
            drift.append("%s expected %s: missing in README.md"
                         % (check["label"], check["expected"]))
    for check in failed_checks:
        failures.append("numeric check failed: %s (%s)"
                        % (check["label"], check["detail"]))
    failures.extend(drift)

    passed_count = len(checks) - len(failed_checks)
    failed_count = len(failed_checks)
    legacy_present = len(LEGACY_CROSS_LAYER_TOKENS) - len(legacy_missing)

    result = {
        "verdict": "PASS" if not failures else "FAIL",
        "readme": str(readme_path),
        "readme_bytes": readme_bytes,
        "cr_bytes": cr_bytes,
        "relative_link_count": len(relative_links),
        "relative_link_unique_count": len(set(relative_links)),
        "relative_image_count": len(relative_images),
        "broken_links": broken_links,
        "lexical_violations": lexical_violations,
        "number_checks_passed": passed_count,
        "number_checks_failed": failed_count,
        "number_checks_total": len(checks),
        "drift": drift,
        "legacy_tokens_present": legacy_present,
        "legacy_tokens_missing": legacy_missing,
        "number_checks": [
            {"label": c["label"], "expected": c["expected"],
             "ok": c["ok"], "detail": c["detail"]}
            for c in checks],
        "failures": failures,
    }

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if not failures else 1

    print("== phase7 README audit ==")
    print("readme: %s" % readme_path)
    print("readme_bytes: %d" % readme_bytes)
    print("cr_bytes: %d" % cr_bytes)
    print("-- links and images --")
    print("relative links: %d (unique %d)"
          % (len(relative_links), len(set(relative_links))))
    print("relative images: %d" % len(relative_images))
    print("broken links (%d): %s" % (len(broken_links), broken_links))
    print("-- lexical (Anti-Paperware) --")
    print("lexical violations (%d): %s"
          % (len(lexical_violations), lexical_violations))
    print("-- headline numbers vs receipts --")
    print("number checks: %d passed, %d failed"
          % (passed_count, failed_count))
    print("drift (%d): %s" % (len(drift), drift))
    print("-- legacy cross-layer tokens --")
    print("legacy tokens present (%d/%d): %s"
          % (legacy_present, len(LEGACY_CROSS_LAYER_TOKENS), legacy_missing))
    print("-- summary --")
    print("failures: %d" % len(failures))
    if failures:
        print("PHASE7_README_AUDIT: FAIL (%d)" % len(failures))
        return 1
    print("PHASE7_README_AUDIT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
