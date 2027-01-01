#!/usr/bin/env python3
"""Deterministic, read-only W3 web audit for OrthoGuard-XDP v2.

Standalone CLI (stdlib only, ASCII-deterministic text output):

    python3 scripts/v2_web_audit.py [--json] [--root DIR] [--dist DIR]

Checks (exit 0 iff every check passes; no file is modified):
  1. ``web/public/data/receipts_summary.json`` and
     ``web/public/data/models_v2_bundle.json`` are cross-checked with zero
     numeric drift against ``common/og_models_v2_exported.h`` (threshold
     defines, architecture defines, leaf-class array and the full
     GBDT/TinyMLP blob contents), the Phase 5 latency 10-trial receipt,
     the Phase 5 T4 5-trial receipt and the Phase 4c live red-team
     receipt.  Header / ABI SHA-256 values stored in the bundle and the
     declared ``OG_ABI_V2_SHA256`` must match the files exactly.  The
     verifier programs/insns are parsed from
     ``bpf-build-verifier-harness-receipt.txt`` and compared (including
     the total) against the summary, the rescore ``run.rows_loaded``
     corpus count and Gate-2 target are cross-checked against
     ``web/src/receiptManifestCaveats.ts``, and the EoT B2/B4, LODO and
     modern-scorecard sections are structurally checked (required keys
     present, ``n_folds == len(folds)``,
     ``populated_scenarios == scenario count``, finite values).
  2. Clause-scoped, negation-aware lexical scan of every file under
     ``web/src/**`` (EN + VI) for unnegated Mpps, line-rate, native NIC,
     bulletproof, unbreakable, zero-day proof and silver bullet claims:
     zero violations required.  A negation (EN or VI) *before* the
     banned term in the same clause licenses the term; a trailing
     negation does not, and neither does a negation in a neighbouring
     clause or sentence.
  3. ``web/src/i18n/copy.ts`` EN and VI disclosures: WSL2 generic
     XDP + TC scope, R1 flow-vs-packet honesty and T4 timing-dependent
     honesty text must all be present.
  4. Optional ``--dist DIR`` (e.g. ``web/dist``): test-fixture markers
     must be absent from every shipped JS file, ``dist/data`` must hold
     exactly the four public JSON artifacts (including a strictly
     validated ``holdout_replay.json``), and the total gzipped JS
     size must be <= 150 kB.  A ``favicon.svg`` at the dist root (copied
     from ``web/public`` by Vite) is explicitly allowed and reported via
     ``dist_has_favicon``; it never affects the strict four-JSON rule.

No build, test, NetNS, XDP or git command is run.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path

__all__ = [
    "main",
    "run_audit",
    "scan_lexical_text",
    "clause_at",
    "parse_copy_disclosures",
    "check_copy_disclosures",
    "check_dist",
    "holdout_replay_errors",
    "parse_receipt_manifest_caveats",
    "parse_verifier_receipt_text",
    "REPO",
]

REPO = Path(__file__).resolve().parents[1]

EXPORTED_HEADER_REL = "common/og_models_v2_exported.h"
ABI_HEADER_REL = "common/og_abi_v2.h"
FEATURES_HEADER_REL = "common/og_features_v2.h"
ABI_HASH_HEADER_REL = "common/og_abi_v2_hash.h"

RECEIPTS_SUMMARY_REL = "web/public/data/receipts_summary.json"
MODELS_BUNDLE_REL = "web/public/data/models_v2_bundle.json"
SAMPLE_FLOWS_REL = "web/public/data/sample_flows.json"
HOLDOUT_REPLAY_REL = "web/public/data/holdout_replay.json"
COPY_REL = "web/src/i18n/copy.ts"
WEB_SRC_REL = "web/src"
FIXTURE_REL = "web/tests/fixtures/parity_vectors_500.json"

LATENCY_REL = "docs/receipts/v2/phase5/latency-10trial-stats.json"
T4_REL = "docs/receipts/v2/phase5/t4-5trial-stats.json"
LIVE_REL = "docs/receipts/v2/phase4c/live-redteam-metrics.json"
RESCORE_4C_REL = "docs/receipts/v2/phase4c/phase2-errata-rescore.json"
RESCORE_4B3_REL = "docs/receipts/v2/phase4b3/phase2-errata-rescore.json"
FULL_RUN_4A2_REL = "docs/receipts/v2/phase4a2/phase2-full-run-eval.json"
VERIFIER_RECEIPT_REL = (
    "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt")
CAVEATS_REL = "web/src/receiptManifestCaveats.ts"

EXPECTED_CORPUS_ROWS = 1021190
EXPECTED_CORPUS_ROWS_FORMATTED = "1,021,190"
EXPECTED_GATE2_TARGET = 0.65

VERIFIER_PROGRAM_NAMES = (
    "xdp_og_v2_entry",
    "xdp_og_v2_t05",
    "xdp_og_v2_tier1",
    "xdp_og_v2_gbdt",
    "xdp_og_v2_mlp",
    "tc_og_v2_egress",
)

EOT_BLOCKS = ("B2", "B4")
EOT_MODEL_NAMES = (
    "advtrain",
    "og_v2_gbdt_mtd",
    "og_v2_nomtd",
    "static_gbdt",
    "tiny_mlp_int8",
    "vanilla",
)
EOT_METRIC_KEYS = (
    "det_rate_adv_at_thr",
    "det_rate_clean_at_thr",
    "fpr_adv_at_thr",
    "fpr_clean_at_thr",
    "roc_auc_adv",
    "roc_auc_clean",
    "threshold_cal_1p5",
)
LODO_METRIC_KEYS = (
    "alert_rate_at_0",
    "f1",
    "fpr_at_operating_point",
    "n",
    "operating_threshold_1.5pct_fpr",
    "pos",
    "pr_auc",
    "recall_at_0.5pct_fpr",
    "recall_at_1pct_fpr",
    "recall_at_operating_point",
    "roc_auc",
)
LODO_MACRO_KEYS = (
    "macro_roc_auc_teacher",
    "macro_roc_auc_tier0_5",
    "macro_pr_auc_teacher",
    "macro_recall_at_operating_point_teacher",
)
MODERN_COUNTED_SECTIONS = (
    "bulk_exfil_vs_chunked_upload",
    "compound",
    "compound_and_modern_dos",
    "dns_tunnel_vs_cdn",
    "extra_regimes",
    "portscan_regimes",
)

PROVENANCE_RELS = (
    LATENCY_REL,
    T4_REL,
    LIVE_REL,
    "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt",
    "docs/receipts/v2/phase4c/phase2-errata-rescore.json",
    "docs/receipts/v2/phase4a2/phase2-errata-rescore.json",
    "docs/receipts/v2/phase4a2/phase2-full-run-eval.json",
)

CODED_RECEIPT_RELS = (LATENCY_REL, T4_REL, LIVE_REL)

FROZEN_RELS = (
    EXPORTED_HEADER_REL,
    ABI_HEADER_REL,
    FEATURES_HEADER_REL,
    ABI_HASH_HEADER_REL,
    RECEIPTS_SUMMARY_REL,
    MODELS_BUNDLE_REL,
    SAMPLE_FLOWS_REL,
    HOLDOUT_REPLAY_REL,
) + CODED_RECEIPT_RELS + (COPY_REL,)

GBDT_BLOB_NAMES = (
    "og_model_tier0_5",
    "og_model_tier1_eps0",
    "og_model_tier1_eps05",
    "og_model_expert_0",
    "og_model_expert_1",
    "og_model_expert_2",
    "og_model_vanilla",
    "og_model_advtrain",
    "og_model_static_gbdt",
)
MLP_BLOB_NAME = "og_model_tiny_mlp_int8"
ALL_BLOB_NAMES = GBDT_BLOB_NAMES + (MLP_BLOB_NAME,)

EXPECTED_DIST_DATA_JSONS = (
    "holdout_replay.json",
    "models_v2_bundle.json",
    "receipts_summary.json",
    "sample_flows.json",
)
MAX_GZIPPED_JS_BYTES = 150 * 1024
DIST_FAVICON_NAME = "favicon.svg"

FIXTURE_MARKERS = (
    "parity_vectors_500",
    "orthoguard-v2-web-parity-vectors/1",
    "threshold_tier05_exact",
    "threshold_gbdt_exact",
    "threshold_mlp_exact",
)

# ---------------------------------------------------------------------------
# Lexical scan (clause-scoped, negation-aware, EN + VI)
# ---------------------------------------------------------------------------

LEXICAL_PATTERNS = (
    ("Mpps", re.compile(r"\bmpps\b", re.IGNORECASE)),
    ("line-rate", re.compile(r"\bline[\s-]?rate\b", re.IGNORECASE)),
    ("native NIC", re.compile(r"\bnative[\s-]?nic\b", re.IGNORECASE)),
    ("bulletproof", re.compile(r"\bbulletproof\b", re.IGNORECASE)),
    ("unbreakable", re.compile(r"\bunbreakable\b", re.IGNORECASE)),
    ("zero-day proof", re.compile(r"\bzero[\s-]?day\s+proof\b", re.IGNORECASE)),
    ("silver bullet", re.compile(r"\bsilver\s+bullet\b", re.IGNORECASE)),
)

NEGATION_RE = re.compile(
    r"\b(?:not|no|never|neither|nor|without|cannot|can't|isn't|aren't|"
    r"doesn't|don't|won't|n't|"
    r"không|chẳng|chưa|đừng)\b",
    re.IGNORECASE,
)

_ABBREVIATIONS = ("e.g", "i.e", "vs", "etc")


def _is_sentence_end(text, pos):
    """True if text[pos] ('.', '!' or '?') terminates a sentence/clause."""
    if text[pos] in "!?":
        return True
    if text[pos] != ".":
        return False
    prefix = re.search(r"([A-Za-z]+(?:\.[A-Za-z]+)*)$", text[:pos])
    if prefix and prefix.group(1).lower() in _ABBREVIATIONS:
        return False
    if pos + 1 >= len(text):
        return True
    following = text[pos + 1]
    return following.isspace() or following in "\"'`)]};:"


def _clause_bounds(text, pos):
    """(start, end) offsets of the clause containing ``pos``."""
    start = 0
    for idx in range(min(pos, len(text))):
        ch = text[idx]
        if ch in ";\n|" or (ch in ".!?" and _is_sentence_end(text, idx)):
            start = idx + 1
    end = len(text)
    for idx in range(pos, len(text)):
        ch = text[idx]
        if ch in ";\n|" or (ch in ".!?" and _is_sentence_end(text, idx)):
            end = idx + 1 if ch in ".!?" else idx
            break
    return start, end


def clause_at(text, pos):
    """Clause containing ``pos``: bounded by sentence ends, ';', '|' or
    newlines.  Commas do not bound clauses, so a leading negation scopes
    over a following ``X, Y or Z`` list inside the same clause."""
    start, end = _clause_bounds(text, pos)
    return text[start:end]


def scan_lexical_text(text, rel="<text>"):
    """Return violations for unnegated banned terms in ``text``.

    A match is licensed only by a negation *before* it in the same
    clause; a trailing negation (e.g. "bulletproof, no doubt") does
    not license the claim.
    """
    violations = []
    for label, pattern in LEXICAL_PATTERNS:
        for match in pattern.finditer(text):
            clause_start, clause_end = _clause_bounds(text, match.start())
            clause = text[clause_start:clause_end]
            prefix = text[clause_start:match.start()]
            if NEGATION_RE.search(prefix) is not None:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            snippet = " ".join(clause.split())
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            violations.append(
                "%s:%d: %s %r without preceding same-clause negation: %s"
                % (rel, line_no, label, match.group(0), snippet))
    return violations


# ---------------------------------------------------------------------------
# Small file helpers
# ---------------------------------------------------------------------------

def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json_object(path):
    """Return (dict, None) or (None, error-string); never raises."""
    rel = path.name
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, "unreadable JSON %s (%s)" % (rel, exc)
    try:
        data = json.loads(text)
    except ValueError as exc:
        return None, "invalid JSON %s (%s)" % (rel, exc)
    if not isinstance(data, dict):
        return None, "JSON %s is not an object (got %s)" % (
            rel, type(data).__name__)
    return data, None


def _dig(obj, *keys):
    cur = obj
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def _short_repr(value, limit=240):
    text = repr(value)
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


# ---------------------------------------------------------------------------
# Receipt-manifest caveats, verifier receipt, EoT/LODO/modern structure
# ---------------------------------------------------------------------------

def _is_finite_number(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def parse_receipt_manifest_caveats(text):
    """Extract the verified constants from receiptManifestCaveats.ts.

    Returns a dict with ``corpus_rows`` / ``corpus_formatted`` /
    ``gate2_target`` / ``rescore_source_path`` / ``gate2_source_path``
    (``None`` when a constant is absent).
    """
    parsed = {
        "corpus_rows": None,
        "corpus_formatted": None,
        "gate2_target": None,
        "rescore_source_path": None,
        "gate2_source_path": None,
    }
    match = re.search(r"\bMANIFEST_CORPUS_ROWS\s*=\s*(\d+)", text)
    if match:
        parsed["corpus_rows"] = int(match.group(1))
    match = re.search(
        r"\bMANIFEST_CORPUS_ROWS_FORMATTED\s*=\s*['\"]([^'\"]*)['\"]", text)
    if match:
        parsed["corpus_formatted"] = match.group(1)
    match = re.search(
        r"\bGATE2_TARGET_RECALL\s*=\s*(\d+(?:\.\d+)?)", text)
    if match:
        parsed["gate2_target"] = float(match.group(1))
    match = re.search(
        r"\bRESCORE_SOURCE_PATH\s*=\s*['\"]([^'\"]*)['\"]", text)
    if match:
        parsed["rescore_source_path"] = match.group(1)
    match = re.search(
        r"\bGATE2_TARGET_SOURCE_PATH\s*=\s*['\"]([^'\"]*)['\"]", text)
    if match:
        parsed["gate2_source_path"] = match.group(1)
    return parsed


def parse_verifier_receipt_text(text):
    """Parse verifier programs/insns from the harness receipt text.

    Cross-checks the libbpf ``processed N insns`` load-log lines
    (program names in load order) against the ``== verifier summary ==``
    ``program[i]: verified insns=N`` lines.  Raises ``ValueError`` on
    any inconsistency; on success returns
    ``{"programs": [{index, name, verified_insns}...],
    "total_verified_insns": sum}``.
    """
    processed = [
        (match.group(1), int(match.group(2)))
        for match in re.finditer(
            r"prog '([^']+)': -- BEGIN PROG LOAD LOG --\s*\r?\n"
            r"processed (\d+) insns",
            text)
    ]
    summary = {}
    for match in re.finditer(r"program\[(\d+)\]:\s*verified insns=(\d+)", text):
        summary[int(match.group(1))] = int(match.group(2))
    if len(processed) != len(VERIFIER_PROGRAM_NAMES):
        raise ValueError(
            "verifier receipt: expected %d prog-load lines, parsed %d"
            % (len(VERIFIER_PROGRAM_NAMES), len(processed)))
    if sorted(summary) != list(range(len(VERIFIER_PROGRAM_NAMES))):
        raise ValueError(
            "verifier receipt: summary program indexes %s != 0..%d"
            % (sorted(summary), len(VERIFIER_PROGRAM_NAMES) - 1))
    programs = []
    for index, ((name, insns), expected_name) in enumerate(
            zip(processed, VERIFIER_PROGRAM_NAMES)):
        if name != expected_name:
            raise ValueError(
                "verifier receipt: program[%d] name %r != %r"
                % (index, name, expected_name))
        if summary[index] != insns:
            raise ValueError(
                "verifier receipt: program[%d] summary insns %d != "
                "load-log processed %d" % (index, summary[index], insns))
        programs.append({
            "index": index,
            "name": name,
            "verified_insns": insns,
        })
    return {
        "programs": programs,
        "total_verified_insns": sum(p["verified_insns"] for p in programs),
    }


def modern_scenario_count(modern):
    """Number of populated modern scenarios, or ``None`` if malformed.

    Counts every scalar entry in the scored scenario sections plus the
    scalar ``keepalive_survival`` entry (22 on the shipped receipt).
    """
    if not isinstance(modern, dict):
        return None
    total = 0
    for section in MODERN_COUNTED_SECTIONS:
        entries = modern.get(section)
        if not isinstance(entries, dict):
            return None
        total += len(entries)
    if "keepalive_survival" not in modern:
        return None
    return total + 1


def _finite_metric_errors(label, block, keys):
    errors = []
    if not isinstance(block, dict):
        return ["%s is not a JSON object" % label]
    for key in keys:
        if key not in block:
            errors.append("%s missing required key %r" % (label, key))
        elif not _is_finite_number(block.get(key)):
            errors.append(
                "%s.%s = %r is not finite" % (label, key, block.get(key)))
    return errors


def eot_structure_errors(eot):
    """Structural/finite errors for the EoT B2/B4 blocks (``[]`` if OK)."""
    if not isinstance(eot, dict):
        return ["eot_salt_aware is not a JSON object"]
    errors = []
    for block_name in EOT_BLOCKS:
        label = "eot_salt_aware.%s" % block_name
        block = eot.get(block_name)
        if not isinstance(block, dict):
            errors.append("%s missing or not a JSON object" % label)
            continue
        for key in ("chaff_max", "eps_frac", "n_candidates", "models"):
            if key not in block:
                errors.append("%s missing required key %r" % (label, key))
        for key in ("chaff_max", "eps_frac", "n_candidates"):
            if key in block and not _is_finite_number(block.get(key)):
                errors.append(
                    "%s.%s = %r is not finite" % (label, key, block.get(key)))
        models = block.get("models")
        if not isinstance(models, dict):
            errors.append("%s.models is not a JSON object" % label)
            continue
        if set(models) != set(EOT_MODEL_NAMES):
            errors.append(
                "%s.models keys %s != expected %s"
                % (label, sorted(models), sorted(EOT_MODEL_NAMES)))
        mtd = models.get("og_v2_gbdt_mtd")
        if isinstance(mtd, dict):
            for sub in ("salt_known", "salt_unaware"):
                errors.extend(_finite_metric_errors(
                    "%s.models.og_v2_gbdt_mtd.%s" % (label, sub),
                    mtd.get(sub), EOT_METRIC_KEYS))
            if "weights" not in mtd:
                errors.append(
                    "%s.models.og_v2_gbdt_mtd missing required key "
                    "'weights'" % label)
        elif "og_v2_gbdt_mtd" in models:
            errors.append(
                "%s.models.og_v2_gbdt_mtd is not a JSON object" % label)
        for model_name in EOT_MODEL_NAMES:
            if model_name == "og_v2_gbdt_mtd":
                continue
            if model_name in models:
                errors.extend(_finite_metric_errors(
                    "%s.models.%s" % (label, model_name),
                    models.get(model_name), EOT_METRIC_KEYS))
    return errors


def lodo_structure_errors(lodo):
    """Structural/finite errors for the LODO section (``[]`` if OK)."""
    if not isinstance(lodo, dict):
        return ["lodo is not a JSON object"]
    errors = []
    errors.extend(_finite_metric_errors("lodo", lodo, LODO_MACRO_KEYS))
    folds = lodo.get("folds")
    if not isinstance(folds, list):
        return errors + ["lodo.folds is not a JSON list"]
    for index, fold in enumerate(folds):
        label = "lodo.folds[%d]" % index
        if not isinstance(fold, dict):
            errors.append("%s is not a JSON object" % label)
            continue
        for key in ("n_attack_test", "n_benign_test", "teacher", "tier0_5"):
            if key not in fold:
                errors.append("%s missing required key %r" % (label, key))
        for key in ("n_attack_test", "n_benign_test"):
            if key in fold and not _is_finite_number(fold.get(key)):
                errors.append(
                    "%s.%s = %r is not finite" % (label, key, fold.get(key)))
        for head in ("teacher", "tier0_5"):
            if head in fold:
                errors.extend(_finite_metric_errors(
                    "%s.%s" % (label, head), fold.get(head), LODO_METRIC_KEYS))
    return errors


def modern_structure_errors(modern):
    """Structural/finite errors for the modern scorecard (``[]`` if OK)."""
    if not isinstance(modern, dict):
        return ["modern_scorecard is not a JSON object"]
    errors = []
    for section in MODERN_COUNTED_SECTIONS:
        entries = modern.get(section)
        label = "modern_scorecard.%s" % section
        if not isinstance(entries, dict):
            errors.append("%s missing or not a JSON object" % label)
            continue
        for key, value in entries.items():
            if not _is_finite_number(value):
                errors.append("%s.%s = %r is not finite" % (label, key, value))
    if "keepalive_survival" not in modern:
        errors.append("modern_scorecard missing 'keepalive_survival'")
    elif not _is_finite_number(modern.get("keepalive_survival")):
        errors.append(
            "modern_scorecard.keepalive_survival = %r is not finite"
            % (modern.get("keepalive_survival"),))
    for key in ("tau_05", "tau_2", "populated_scenarios"):
        if key not in modern:
            errors.append("modern_scorecard missing required key %r" % key)
        elif not _is_finite_number(modern.get(key)):
            errors.append(
                "modern_scorecard.%s = %r is not finite"
                % (key, modern.get(key)))
    return errors


KERNEL_REACHED_KEYS = ("tier05", "tier1", "tier2_gbdt", "tier2_mlp")


def _kernel_dispatch_for_snapshot(snap):
    """Independent mirror of the packet-stage dispatch in og_xdp_v2.bpf.c."""
    features = snap.get("features")
    pkt_idx = snap.get("pkt_idx")
    eval_stage = snap.get("eval_stage")
    if not isinstance(features, list) or len(features) != 30:
        return None
    has_meta = any(
        isinstance(features[i], (int, float)) and not isinstance(features[i], bool)
        and features[i] != 0
        for i in (21, 22, 23))
    if pkt_idx == 1 and has_meta:
        dispatch = "early_pkt1"
    elif pkt_idx == 3:
        dispatch = "early_pkt3"
    elif pkt_idx == 6:
        dispatch = "window_first"
    elif isinstance(pkt_idx, int) and pkt_idx > 6 and (pkt_idx - 6) % 32 == 0:
        dispatch = "window_periodic"
    else:
        dispatch = "none_unevaluated"
    return {
        "dispatch": dispatch,
        "is_live": dispatch != "none_unevaluated",
        "flush": pkt_idx == 2 and eval_stage == 2,
    }


def _kernel_live_expected(snap, salt_hex, slot, state, thresholds):
    """Expected kernel_live entry for one snapshot/salt/slot given cache state."""
    oracle = snap.get("oracle") if isinstance(snap.get("oracle"), dict) else {}
    meta = _kernel_dispatch_for_snapshot(snap)
    dispatch = meta["dispatch"] if meta else "none_unevaluated"
    pkt_idx = snap.get("pkt_idx")
    periodic = (isinstance(pkt_idx, int) and pkt_idx > 6
                and (pkt_idx - 6) % 32 == 0)
    t05 = oracle.get("tier05", {}).get("score")
    tier1 = oracle.get("tier1", {})
    mlp = oracle.get("tiny_mlp_int8", {})
    gbdt_entry = oracle.get("gbdt_mtd_by_salt", {}).get(salt_hex, {})
    has_all = all(isinstance(v, (int, float)) and not isinstance(v, bool)
                  for v in (
                      t05, tier1.get("score"), tier1.get("leaf_class"),
                      mlp.get("score"), gbdt_entry.get("score"),
                      gbdt_entry.get("primary_expert"),
                      gbdt_entry.get("flow_hash_u32")))
    if not meta or not has_all:
        return None, state
    tau05 = thresholds["tau_05"]
    tau_gbdt = thresholds["tau_2_gbdt"]
    tau_mlp = thresholds["tau_2_mlp"]
    prior = state
    reached = {key: False for key in KERNEL_REACHED_KEYS}
    stages = []
    tier2_score = None
    tier2_verdict = None
    if prior == "BLOCK":
        verdict, terminal, state = "XDP_DROP", "entry_cached_drop", "BLOCK"
    elif prior == "CLEAR_BENIGN" and not periodic:
        verdict, terminal, state = "XDP_PASS", "entry_cached_pass", "CLEAR_BENIGN"
    elif dispatch == "none_unevaluated":
        verdict, terminal = "XDP_PASS", "entry_unevaluated_pass"
    elif dispatch in ("early_pkt1", "early_pkt3"):
        reached["tier05"] = True
        stages.append("tier05")
        if t05 > tau05:
            verdict, terminal, state = "XDP_DROP", "tier05", "BLOCK"
        else:
            verdict, terminal = "XDP_PASS", "tier05"
    else:
        reached["tier1"] = True
        stages.append("tier1")
        leaf = tier1["leaf_class"]
        if leaf == 2:
            verdict, terminal, state = "XDP_DROP", "tier1", "BLOCK"
        elif leaf == 1:
            verdict, terminal, state = "XDP_PASS", "tier1", "CLEAR_BENIGN"
        else:
            terminal = "tier2_gbdt" if slot == "gbdt" else "tier2_mlp"
            reached[terminal] = True
            stages.append(terminal)
            if slot == "gbdt":
                tier2_score = gbdt_entry["score"]
                tier2_verdict = ("DROP" if tier2_score > tau_gbdt else "PASS")
            else:
                tier2_score = mlp["score"]
                tier2_verdict = ("DROP" if tier2_score > tau_mlp else "PASS")
            if tier2_verdict == "DROP":
                verdict, state = "XDP_DROP", "BLOCK"
            else:
                verdict = "XDP_PASS"
    entry = {
        "verdict": verdict,
        "terminal_stage": terminal,
        "stages_executed": stages,
        "reached": reached,
        "flow_verdict_before": prior,
        "flow_verdict_after": state,
        "dispatch_stage": dispatch,
        "pkt_idx": pkt_idx,
        "is_live_kernel_eval_point": meta["is_live"],
        "offline_short_flow_flush": meta["flush"],
        "primary_expert": gbdt_entry["primary_expert"],
        "flow_hash_u32": gbdt_entry["flow_hash_u32"],
        "tier05_score": t05 if reached["tier05"] else None,
        "tier05_verdict": (
            ("DROP" if t05 > tau05 else "PASS_TO_NEXT")
            if reached["tier05"] else None),
        "tier1_leaf_class": (
            tier1["leaf_class"] if reached["tier1"] else None),
        "tier1_verdict": (
            {0: "ESCALATE", 1: "PASS", 2: "DROP"}[tier1["leaf_class"]]
            if reached["tier1"] else None),
        "tier1_score": tier1["score"] if reached["tier1"] else None,
        "tier2_score": tier2_score,
        "tier2_verdict": tier2_verdict,
    }
    return entry, state


def sample_flows_provenance_errors(samples, thresholds):
    """Validate snapshot provenance metadata and oracle.kernel_live_by_salt."""
    errors = []
    if not isinstance(samples, dict):
        return ["sample_flows is not a JSON object"]
    if not isinstance(thresholds, dict) or not all(
            _is_finite_number(thresholds.get(key))
            for key in ("tau_05", "tau_2_gbdt", "tau_2_mlp")):
        return ["thresholds unavailable for kernel_live replay check"]
    salts = samples.get("salts")
    salt_hexes = (
        [entry.get("hex") for entry in salts if isinstance(entry, dict)]
        if isinstance(salts, list) else [])
    flows = samples.get("flows")
    if not isinstance(flows, list) or not flows:
        return ["sample_flows.flows is missing or empty"]
    for flow in flows:
        if not isinstance(flow, dict):
            errors.append("sample_flows contains a non-object flow")
            continue
        flow_id = flow.get("id", "<unknown>")
        snapshots = flow.get("snapshots")
        if not isinstance(snapshots, list) or not snapshots:
            errors.append("flow %s has no snapshots" % flow_id)
            continue
        live_by_salt = {}
        for snap_idx, snap in enumerate(snapshots):
            label = "flow %s snapshots[%d]" % (flow_id, snap_idx)
            if not isinstance(snap, dict):
                errors.append("%s is not an object" % label)
                continue
            meta = _kernel_dispatch_for_snapshot(snap)
            if meta is None:
                errors.append("%s has malformed features" % label)
                continue
            if snap.get("kernel_dispatch_stage") != meta["dispatch"]:
                errors.append(
                    "%s kernel_dispatch_stage %r != expected %r"
                    % (label, snap.get("kernel_dispatch_stage"),
                       meta["dispatch"]))
            if snap.get("is_live_kernel_eval_point") is not meta["is_live"]:
                errors.append(
                    "%s is_live_kernel_eval_point %r != expected %r"
                    % (label, snap.get("is_live_kernel_eval_point"),
                       meta["is_live"]))
            if snap.get("offline_short_flow_flush") is not meta["flush"]:
                errors.append(
                    "%s offline_short_flow_flush %r != expected %r"
                    % (label, snap.get("offline_short_flow_flush"),
                       meta["flush"]))
            if meta["dispatch"] in ("early_pkt1", "early_pkt3", "none_unevaluated"):
                if snap.get("pkt_idx") in (1, 2, 3):
                    oracle_live = (snap.get("oracle") or {}).get(
                        "kernel_live_by_salt", {})
                    for salt_hex in salt_hexes:
                        for slot in ("gbdt", "mlp"):
                            entry = (oracle_live.get(salt_hex) or {}).get(slot)
                            if isinstance(entry, dict):
                                reached = entry.get("reached") or {}
                                if reached.get("tier2_gbdt") or reached.get("tier2_mlp"):
                                    errors.append(
                                        "%s salt %s slot %s reaches Tier-2 on pkt %r"
                                        % (label, salt_hex, slot, snap.get("pkt_idx")))
            oracle = snap.get("oracle")
            if not isinstance(oracle, dict):
                errors.append("%s.oracle is not an object" % label)
                continue
            live = oracle.get("kernel_live_by_salt")
            if not isinstance(live, dict):
                errors.append("%s.oracle.kernel_live_by_salt is not an object" % label)
                continue
            if sorted(live.keys()) != sorted(salt_hexes):
                errors.append(
                    "%s.oracle.kernel_live_by_salt salts %s != %s"
                    % (label, sorted(live.keys()), sorted(salt_hexes)))
            for salt_hex in salt_hexes:
                for slot in ("gbdt", "mlp"):
                    entry = (live.get(salt_hex) or {}).get(slot)
                    if not isinstance(entry, dict):
                        errors.append(
                            "%s salt %s slot %s missing kernel_live entry"
                            % (label, salt_hex, slot))
                        continue
                    live_by_salt.setdefault((salt_hex, slot), []).append(
                        (snap, entry))
    # Stateful replay cross-check for every flow/salt/slot.
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        flow_id = flow.get("id", "<unknown>")
        snapshots = flow.get("snapshots")
        if not isinstance(snapshots, list):
            continue
        for salt_hex in salt_hexes:
            for slot in ("gbdt", "mlp"):
                state = "NONE"
                for snap_idx, snap in enumerate(snapshots):
                    if not isinstance(snap, dict):
                        continue
                    expected, state = _kernel_live_expected(
                        snap, salt_hex, slot, state, thresholds)
                    if expected is None:
                        continue
                    live = (snap.get("oracle") or {}).get(
                        "kernel_live_by_salt", {})
                    actual = (live.get(salt_hex) or {}).get(slot)
                    label = "flow %s snapshots[%d] salt %s slot %s" % (
                        flow_id, snap_idx, salt_hex, slot)
                    if not isinstance(actual, dict):
                        errors.append("%s missing kernel_live entry" % label)
                        continue
                    for key, value in expected.items():
                        if actual.get(key) != value:
                            errors.append(
                                "%s kernel_live.%s %r != expected %r"
                                % (label, key, actual.get(key), value))
    return errors


# ---------------------------------------------------------------------------
# Exported-header parsing (mirrors the OGM2 layouts in og_model_v2_abi.h)
# ---------------------------------------------------------------------------

_OGM2_MAGIC = 0x324D474F


def _parse_int_define(text, name):
    match = re.search(
        r"^#define\s+%s\s+(-?\d+)\s*$" % re.escape(name),
        text, re.MULTILINE)
    if not match:
        raise ValueError("define %s not found" % name)
    return int(match.group(1))


def _parse_header_array(text, name):
    match = re.search(
        r"\b%s\[\d*\]\s*=\s*\{(.*?)\}\s*;" % re.escape(name),
        text, re.DOTALL)
    if not match:
        raise ValueError("header array %s not found" % name)
    return [int(tok) for tok in re.findall(r"-?\d+", match.group(1))]


def _parse_gbdt_blob(name, data):
    offset = 0

    def take(fmt):
        nonlocal offset
        size = struct.calcsize(fmt)
        if offset + size > len(data):
            raise ValueError("%s: truncated GBDT blob" % name)
        values = struct.unpack_from(fmt, data, offset)
        offset += size
        return values

    magic, kind, n_trees, score_shift = (take("<I")[0], take("<I")[0],
                                         take("<I")[0], take("<I")[0])
    if magic != _OGM2_MAGIC:
        raise ValueError("%s: bad OGM2 magic %#x" % (name, magic))
    if kind != 0:
        raise ValueError("%s: expected GBDT kind 0, got %d" % (name, kind))
    trees = []
    for tree_index in range(n_trees):
        n_nodes = take("<I")[0]
        nodes = []
        for _ in range(n_nodes):
            feature, threshold, left, right, leaf_score = take("<iiiii")
            nodes.append({
                "feature": feature,
                "threshold": threshold,
                "left": left,
                "right": right,
                "leaf_score": leaf_score,
            })
        trees.append({
            "tree_index": tree_index,
            "root": 0,
            "n_nodes": n_nodes,
            "nodes": nodes,
        })
    if offset != len(data):
        raise ValueError("%s: %d trailing bytes in GBDT blob"
                         % (name, len(data) - offset))
    return {"n_trees": n_trees, "score_shift": score_shift, "trees": trees}


def _parse_mlp_blob(name, data):
    offset = 0

    def take(fmt):
        nonlocal offset
        size = struct.calcsize(fmt)
        if offset + size > len(data):
            raise ValueError("%s: truncated MLP blob" % name)
        values = struct.unpack_from(fmt, data, offset)
        offset += size
        return values

    magic, kind, n_layers, score_shift = (take("<I")[0], take("<I")[0],
                                          take("<I")[0], take("<I")[0])
    if magic != _OGM2_MAGIC:
        raise ValueError("%s: bad OGM2 magic %#x" % (name, magic))
    if kind != 1:
        raise ValueError("%s: expected MLP kind 1, got %d" % (name, kind))
    n_in = take("<I")[0]
    mean_q4 = [take("<i")[0] for _ in range(n_in)]
    inv_std_q8 = [take("<i")[0] for _ in range(n_in)]
    layers = []
    for layer_index in range(n_layers):
        in_dim = take("<I")[0]
        out_dim = take("<I")[0]
        shift = take("<i")[0]
        weights = [[take("<b")[0] for _ in range(in_dim)]
                   for _ in range(out_dim)]
        bias = [take("<i")[0] for _ in range(out_dim)]
        layers.append({
            "layer_index": layer_index,
            "in_dim": in_dim,
            "out_dim": out_dim,
            "shift": shift,
            "relu": layer_index != n_layers - 1,
            "weights": weights,
            "bias": bias,
        })
    if offset != len(data):
        raise ValueError("%s: %d trailing bytes in MLP blob"
                         % (name, len(data) - offset))
    return {
        "n_layers": n_layers,
        "n_in": n_in,
        "score_shift": score_shift,
        "mean_q4": mean_q4,
        "inv_std_q8": inv_std_q8,
        "layers": layers,
    }


def _parse_tier05_indices(abi_text):
    start = abi_text.index("OG_V2_TIER05_INDICES")
    brace = abi_text.index("{", start)
    end = abi_text.index("};", start)
    return [int(tok) for tok in re.findall(r"\d+", abi_text[brace:end])]


# ---------------------------------------------------------------------------
# copy.ts disclosure extraction / checking
# ---------------------------------------------------------------------------

_DISCLOSURE_FIELDS = ("scopeNote", "r1FlowVsPacketNote", "t4TimingNote")

_DISCLOSURE_TOKENS = {
    ("en", "scopeNote"): (
        "WSL2 Generic XDP + TC", "not native NIC", "no Mpps claim"),
    ("vi", "scopeNote"): (
        "WSL2 Generic XDP + TC", "không phải native NIC",
        "không tuyên bố Mpps"),
    ("en", "r1FlowVsPacketNote"): (
        "flow-level", "packet-level", "different denominators"),
    ("vi", "r1FlowVsPacketNote"): (
        "theo flow", "theo gói", "mẫu số khác nhau"),
    ("en", "t4TimingNote"): ("timing-dependent", "non-deterministic"),
    ("vi", "t4TimingNote"): ("phụ thuộc thời điểm", "không xác định"),
}


def parse_copy_disclosures(text):
    """Extract {locale: {field: value}} for the three disclosure fields."""
    constant = ""
    match = re.search(r"WSL2_SCOPE_NOTE_EN\s*=\s*'([^']*)'", text)
    if match:
        constant = match.group(1)
    en_start = text.find("const en:")
    if en_start < 0:
        return {}
    vi_start = text.find("const vi:", en_start)
    if vi_start < 0:
        return {}
    copy_start = text.find("export const copy", vi_start)
    blocks = {
        "en": text[en_start:vi_start],
        "vi": text[vi_start: copy_start if copy_start >= 0 else len(text)],
    }
    parsed = {}
    for locale, block in blocks.items():
        fields = {}
        for field in _DISCLOSURE_FIELDS:
            found = re.search(
                r"%s:\s*(WSL2_SCOPE_NOTE_EN|'([^']*)')" % re.escape(field),
                block, re.DOTALL)
            if not found:
                fields[field] = ""
            elif found.group(1) == "WSL2_SCOPE_NOTE_EN":
                fields[field] = constant
            else:
                fields[field] = found.group(2) or ""
        parsed[locale] = fields
    return parsed


def check_copy_disclosures(root):
    """Return disclosure failures for web/src/i18n/copy.ts under root."""
    path = Path(root) / COPY_REL
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return ["%s unreadable (%s)" % (COPY_REL, exc)]
    parsed = parse_copy_disclosures(text)
    failures = []
    for locale in ("en", "vi"):
        fields = parsed.get(locale)
        if fields is None:
            failures.append(
                "%s: %s locale block not found" % (COPY_REL, locale))
            continue
        for field in _DISCLOSURE_FIELDS:
            value = fields.get(field, "")
            if not value:
                failures.append(
                    "%s: %s %s missing or empty" % (COPY_REL, locale, field))
                continue
            for token in _DISCLOSURE_TOKENS[(locale, field)]:
                if token not in value:
                    failures.append(
                        "%s: %s %s missing %r" % (COPY_REL, locale, field, token))
    return failures


# ---------------------------------------------------------------------------
# Held-out replay validation + optional dist checks
# ---------------------------------------------------------------------------

HOLDOUT_SCHEMA = "orthoguard-v2-web-holdout-replay/1"
_HOLDOUT_SALT_HEXES = (
    "0x00000000", "0x3c6ef372", "0xdeadbeef", "0xffffffff")
_HOLDOUT_SAMPLE_FIELDS = (
    "id", "family", "subtype", "ground_truth", "pkt_idx", "eval_stage",
    "kernel_dispatch_stage", "is_live_kernel_eval_point", "flow_key_hex",
    "features", "oracle")
_HOLDOUT_ORACLE_KEYS = (
    "tier05_score", "tier1_leaf_class", "tier1_leaf_index", "mlp_score",
    "gbdt_score_by_salt", "offline_verdict_gbdt_by_salt",
    "offline_verdict_mlp", "live_verdict_gbdt_s0", "live_terminal_gbdt_s0")
_HOLDOUT_LIVE_TERMINALS = (
    "entry_unevaluated_pass", "tier05", "tier1", "tier2_gbdt")


def _expected_holdout_abi_sha256(root):
    """Expected holdout abi_sha256 from the models bundle or hash header."""
    root = Path(root)
    models, err = _load_json_object(root / MODELS_BUNDLE_REL)
    if err is None and isinstance(models, dict):
        source = models.get("source")
        if isinstance(source, dict):
            abi = source.get("abi_sha256")
            if isinstance(abi, str) and abi:
                return abi
    hash_path = root / ABI_HASH_HEADER_REL
    if hash_path.is_file():
        try:
            text = hash_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None
        match = re.search(
            r'OG_ABI_V2_SHA256\s+"([0-9a-fA-F]+)"', text)
        if match:
            return match.group(1).lower()
    return None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def holdout_replay_errors(payload, text=None, expected_abi_sha256=None):
    """Strict structural errors for a holdout-replay payload (``[]`` if OK).

    Every returned string mentions ``holdout``.
    """
    errors = []

    def fail(message):
        errors.append("holdout: %s" % message)

    if text is not None:
        if not isinstance(text, str):
            text = str(text)
        for needle in ("parity_vectors_500",
                       "orthoguard-v2-web-parity-vectors"):
            if needle in text:
                fail("JSON text must not contain %r" % needle)
    if not isinstance(payload, dict):
        fail("payload is not a JSON object")
        return errors
    if payload.get("schema") != HOLDOUT_SCHEMA:
        fail("schema %r != %r" % (payload.get("schema"), HOLDOUT_SCHEMA))
    abi = payload.get("abi_sha256")
    if not isinstance(abi, str) or not abi:
        fail("abi_sha256 missing or not a non-empty string")
    elif expected_abi_sha256 is None:
        fail("abi_sha256 expected value unavailable from models bundle "
             "source.abi_sha256 and abi hash header")
    elif abi != expected_abi_sha256:
        fail("abi_sha256 %r != expected %r" % (abi, expected_abi_sha256))
    provenance = payload.get("provenance")
    if not isinstance(provenance, dict) or not provenance:
        fail("provenance missing or not a non-empty object")
        provenance = {}
    else:
        if not provenance.get("dataset"):
            fail("provenance missing 'dataset'")
        if provenance.get("split") != "heldout_eval":
            fail("provenance.split %r != 'heldout_eval'"
                 % (provenance.get("split"),))
        if provenance.get("stratification_seed") != 20261229:
            fail("provenance.stratification_seed %r != 20261229"
                 % (provenance.get("stratification_seed"),))
        source_files = provenance.get("source_files")
        if not isinstance(source_files, list) or not source_files:
            fail("provenance.source_files must be a non-empty list")
        for key in ("source_files_sha256", "n_samples", "n_benign",
                    "n_attack", "scope_note"):
            if key not in provenance or provenance.get(key) in (None, ""):
                fail("provenance missing %r" % key)
        if not provenance.get("field_encoding"):
            fail("provenance missing 'field_encoding'")
        overlap_prov = provenance.get("overlap_with_sample_scenarios")
        if not isinstance(overlap_prov, dict):
            fail("provenance.overlap_with_sample_scenarios missing or "
                 "not an object")
        elif not isinstance(overlap_prov.get("sample_ids"), list) \
                or not overlap_prov.get("sample_ids"):
            fail("provenance.overlap_with_sample_scenarios.sample_ids "
                 "must be a non-empty list")
    thresholds = payload.get("thresholds")
    if not isinstance(thresholds, dict) or not thresholds:
        fail("thresholds missing or not a non-empty object")
    salts = payload.get("salts")
    if not isinstance(salts, list) or len(salts) != 4:
        fail("salts must have exactly 4 entries (got %r)"
             % (len(salts) if isinstance(salts, list) else salts,))
    samples = payload.get("samples")
    if not isinstance(samples, list):
        fail("samples missing or not a list")
        samples = []
    n_benign_actual = 0
    n_attack_actual = 0
    for index, sample in enumerate(samples):
        label = "samples[%d]" % index
        if not isinstance(sample, dict):
            fail("%s is not an object" % label)
            continue
        for field in _HOLDOUT_SAMPLE_FIELDS:
            if field not in sample:
                fail("%s missing required field %r" % (label, field))
        if "overlap_with_sample_scenarios" in sample \
                and sample["overlap_with_sample_scenarios"] is not True:
            fail("%s.overlap_with_sample_scenarios %r is not boolean true"
                 % (label, sample["overlap_with_sample_scenarios"]))
        features = sample.get("features")
        if not isinstance(features, list) or len(features) != 30:
            fail("%s.features must be a list of 30 ints" % label)
        else:
            for pos, value in enumerate(features):
                if not _is_int(value) \
                        or not -2147483648 <= value <= 2147483647:
                    fail("%s.features[%d] = %r is not an int32 int"
                         % (label, pos, value))
                    break
        ground_truth = sample.get("ground_truth")
        if not _is_int(ground_truth) or ground_truth not in (0, 1):
            fail("%s.ground_truth %r not in {0, 1}" % (label, ground_truth))
        elif ground_truth == 0:
            n_benign_actual += 1
        else:
            n_attack_actual += 1
        oracle = sample.get("oracle")
        if not isinstance(oracle, dict):
            fail("%s.oracle is not an object" % label)
            continue
        for key in _HOLDOUT_ORACLE_KEYS:
            if key not in oracle:
                fail("%s.oracle missing required key %r" % (label, key))
        for key in ("tier05_score", "tier1_leaf_index", "mlp_score"):
            if key in oracle and not _is_int(oracle[key]):
                fail("%s.oracle.%s %r is not an int"
                     % (label, key, oracle[key]))
        if "tier1_leaf_class" in oracle and (
                not _is_int(oracle["tier1_leaf_class"])
                or oracle["tier1_leaf_class"] not in (0, 1, 2)):
            fail("%s.oracle.tier1_leaf_class %r not in {0, 1, 2}"
                 % (label, oracle["tier1_leaf_class"]))
        if "gbdt_score_by_salt" in oracle:
            value = oracle["gbdt_score_by_salt"]
            parts = value.split(",") if isinstance(value, str) else []
            scores_ok = len(parts) == 4 and all(
                re.fullmatch(r"-?\d+", part.strip()) is not None
                for part in parts)
            if not scores_ok:
                fail("%s.oracle.gbdt_score_by_salt %r must be a "
                     "comma-separated string of 4 ints in salts[] order"
                     % (label, value))
        if "offline_verdict_gbdt_by_salt" in oracle:
            value = oracle["offline_verdict_gbdt_by_salt"]
            parts = value.split(",") if isinstance(value, str) else []
            if len(parts) != 4 or any(
                    part.strip() not in ("PASS", "DROP") for part in parts):
                fail("%s.oracle.offline_verdict_gbdt_by_salt %r must be a "
                     "comma-separated string of 4 PASS/DROP values in "
                     "salts[] order" % (label, value))
        if "offline_verdict_mlp" in oracle \
                and oracle["offline_verdict_mlp"] not in ("DROP", "PASS"):
            fail("%s.oracle.offline_verdict_mlp %r not in {'DROP', 'PASS'}"
                 % (label, oracle["offline_verdict_mlp"]))
        if "live_verdict_gbdt_s0" in oracle \
                and oracle["live_verdict_gbdt_s0"] not in (
                    "XDP_DROP", "XDP_PASS"):
            fail("%s.oracle.live_verdict_gbdt_s0 %r invalid"
                 % (label, oracle["live_verdict_gbdt_s0"]))
        if "live_terminal_gbdt_s0" in oracle \
                and oracle["live_terminal_gbdt_s0"] not in (
                    _HOLDOUT_LIVE_TERMINALS):
            fail("%s.oracle.live_terminal_gbdt_s0 %r invalid"
                 % (label, oracle["live_terminal_gbdt_s0"]))
    summary = payload.get("summary")
    if not isinstance(summary, dict):
        fail("summary missing or not an object")
    else:
        n_samples = summary.get("n_samples")
        n_benign = summary.get("n_benign")
        n_attack = summary.get("n_attack")
        if not (_is_int(n_samples) and _is_int(n_benign)
                and _is_int(n_attack)):
            fail("summary n_samples/n_benign/n_attack must be ints "
                 "(got %r/%r/%r)" % (n_samples, n_benign, n_attack))
        else:
            if n_samples != len(samples):
                fail("summary.n_samples %r != len(samples) %d"
                     % (n_samples, len(samples)))
            if n_benign + n_attack != n_samples:
                fail("summary.n_benign + n_attack %r != n_samples %r"
                     % (n_benign + n_attack, n_samples))
            if n_benign != n_benign_actual or n_attack != n_attack_actual:
                fail("summary benign/attack %r/%r != ground_truth "
                     "counts %r/%r" % (n_benign, n_attack,
                                       n_benign_actual, n_attack_actual))
            prov_n = provenance.get("n_samples") \
                if isinstance(provenance, dict) else None
            if prov_n is not None and n_samples != prov_n:
                fail("summary.n_samples %r != provenance.n_samples %r"
                     % (n_samples, prov_n))
    return errors


def check_dist(root, dist_path):
    """Return (info-dict, failures) for a built web/dist tree."""
    root = Path(root)
    dist_path = Path(dist_path)
    info = {
        "dist_checked": True,
        "dist_js_file_count": 0,
        "gzipped_js_bytes": 0,
        "dist_data_jsons": [],
        "dist_has_favicon": False,
    }
    failures = []
    if not dist_path.is_dir():
        failures.append("dist directory not found: %s" % dist_path)
        return info, failures

    js_files = sorted(
        p for p in dist_path.rglob("*.js") if p.is_file())
    info["dist_js_file_count"] = len(js_files)
    gzipped_total = 0
    for js_path in js_files:
        raw = js_path.read_bytes()
        gzipped_total += len(gzip.compress(raw, compresslevel=9, mtime=0))
    info["gzipped_js_bytes"] = gzipped_total
    if gzipped_total > MAX_GZIPPED_JS_BYTES:
        failures.append(
            "gzipped JS %d bytes exceeds 150 kB (%d bytes)"
            % (gzipped_total, MAX_GZIPPED_JS_BYTES))

    markers = list(FIXTURE_MARKERS)
    fixture_path = root / FIXTURE_REL
    if fixture_path.is_file():
        fixture, err = _load_json_object(fixture_path)
        if err is None:
            schema = fixture.get("schema")
            if isinstance(schema, str) and schema and schema not in markers:
                markers.append(schema)
    marker_bytes = [(m, m.encode("utf-8")) for m in markers]
    for js_path in js_files:
        raw = js_path.read_bytes()
        try:
            rel = js_path.relative_to(dist_path).as_posix()
        except ValueError:
            rel = js_path.name
        for marker, needle in marker_bytes:
            if needle in raw:
                failures.append(
                    "fixture marker %r present in dist JS %s" % (marker, rel))

    data_dir = dist_path / "data"
    if not data_dir.is_dir():
        failures.append("dist/data directory not found: %s" % data_dir)
    else:
        jsons = sorted(
            p.name for p in data_dir.rglob("*.json") if p.is_file())
        info["dist_data_jsons"] = jsons
        if len(jsons) != len(EXPECTED_DIST_DATA_JSONS) \
                or set(jsons) != set(EXPECTED_DIST_DATA_JSONS):
            failures.append(
                "dist/data JSONs %s != expected exactly %s"
                % (jsons, sorted(EXPECTED_DIST_DATA_JSONS)))

    # Strict held-out replay validation (dist copy) + parity-file ban.
    for parity_path in sorted(
            p for p in dist_path.rglob("parity_vectors_500.json")
            if p.is_file()):
        try:
            parity_rel = parity_path.relative_to(dist_path).as_posix()
        except ValueError:
            parity_rel = parity_path.name
        failures.append(
            "holdout: dist must not contain parity_vectors_500.json "
            "anywhere (found %s)" % parity_rel)
    if data_dir.is_dir():
        holdout_path = data_dir / "holdout_replay.json"
        if not holdout_path.is_file():
            failures.append(
                "holdout: dist/data/holdout_replay.json missing")
        else:
            try:
                holdout_text = holdout_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                failures.append(
                    "holdout: dist/data/holdout_replay.json unreadable "
                    "(%s)" % exc)
            else:
                holdout_payload, holdout_err = _load_json_object(
                    holdout_path)
                if holdout_err is not None:
                    failures.append("holdout: %s" % holdout_err)
                else:
                    failures.extend(holdout_replay_errors(
                        holdout_payload,
                        text=holdout_text,
                        expected_abi_sha256=(
                            _expected_holdout_abi_sha256(root))))

    # Vite copies web/public/favicon.svg to the dist root.  Its presence
    # is explicitly allowed here and must not trip the strict dist/data
    # four-JSON rule above; absence is tolerated as well (synthetic
    # dist trees in tests omit it), so this is reported, never a failure.
    # (Index-link integrity for the favicon is covered by
    # tests/v2/test_web_w4_deploy.py.)
    info["dist_has_favicon"] = (dist_path / DIST_FAVICON_NAME).is_file()
    return info, failures


# ---------------------------------------------------------------------------
# Full audit
# ---------------------------------------------------------------------------

def run_audit(root, dist_path=None):
    """Run every check against ``root``; return the result dict."""
    root = Path(root)
    drift = []
    checks_total = [0]
    checks_failed = [0]

    def add_drift(message):
        checks_total[0] += 1
        checks_failed[0] += 1
        drift.append(message)

    def compare(label, actual, expected):
        checks_total[0] += 1
        if actual != expected:
            checks_failed[0] += 1
            drift.append("%s: %s != %s" % (
                label, _short_repr(actual), _short_repr(expected)))

    def require_finite(label, value):
        checks_total[0] += 1
        if not _is_finite_number(value):
            checks_failed[0] += 1
            drift.append("%s: required value %r is not finite"
                         % (label, value))

    frozen_hashes = {}
    for rel in FROZEN_RELS:
        path = root / rel
        frozen_hashes[rel] = _sha256_file(path) if path.is_file() else None
        if frozen_hashes[rel] is None:
            add_drift("frozen file missing: %s" % rel)

    receipts, err = _load_json_object(root / RECEIPTS_SUMMARY_REL)
    if err is not None:
        add_drift("%s: %s" % (RECEIPTS_SUMMARY_REL, err))
    models, err = _load_json_object(root / MODELS_BUNDLE_REL)
    if err is not None:
        add_drift("%s: %s" % (MODELS_BUNDLE_REL, err))
    latency, err = _load_json_object(root / LATENCY_REL)
    if err is not None:
        add_drift("%s: %s" % (LATENCY_REL, err))
    t4, err = _load_json_object(root / T4_REL)
    if err is not None:
        add_drift("%s: %s" % (T4_REL, err))
    live, err = _load_json_object(root / LIVE_REL)
    if err is not None:
        add_drift("%s: %s" % (LIVE_REL, err))
    rescore_4c, err = _load_json_object(root / RESCORE_4C_REL)
    if err is not None:
        add_drift("%s: %s" % (RESCORE_4C_REL, err))
    rescore_4b3, err = _load_json_object(root / RESCORE_4B3_REL)
    if err is not None:
        add_drift("%s: %s" % (RESCORE_4B3_REL, err))
    full_run, err = _load_json_object(root / FULL_RUN_4A2_REL)
    if err is not None:
        add_drift("%s: %s" % (FULL_RUN_4A2_REL, err))
    samples, err = _load_json_object(root / SAMPLE_FLOWS_REL)
    if err is not None:
        add_drift("%s: %s" % (SAMPLE_FLOWS_REL, err))

    # ---- exported header -------------------------------------------------
    exported_text = None
    abi_text = None
    abi_declared_sha = None
    defines = {}
    leaf_class = None
    parsed_blobs = {}
    exported_path = root / EXPORTED_HEADER_REL
    if exported_path.is_file():
        try:
            exported_text = exported_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            add_drift("%s unreadable (%s)" % (EXPORTED_HEADER_REL, exc))
    if exported_text is not None:
        for name in (
                "OG_EXPORTED_TAU_05", "OG_EXPORTED_TAU_2_GBDT",
                "OG_EXPORTED_TAU_2_MLP", "OG_EXPORTED_TIER05_TREES",
                "OG_EXPORTED_TIER1_TREES", "OG_EXPORTED_EXPERT_TREES",
                "OG_EXPORTED_MLP_LAYERS", "OG_EXPORTED_TOTAL_BYTES"):
            try:
                defines[name] = _parse_int_define(exported_text, name)
            except ValueError as exc:
                add_drift(str(exc))
        header_thresholds = {
            "tau_05": defines.get("OG_EXPORTED_TAU_05"),
            "tau_2_gbdt": defines.get("OG_EXPORTED_TAU_2_GBDT"),
            "tau_2_mlp": defines.get("OG_EXPORTED_TAU_2_MLP"),
        }
        try:
            leaf_class = _parse_header_array(
                exported_text, "og_exported_tier1_leaf_class")
        except ValueError as exc:
            add_drift(str(exc))
        blob_bytes = {}
        for name in ALL_BLOB_NAMES:
            try:
                values = _parse_header_array(exported_text, name)
            except ValueError as exc:
                add_drift(str(exc))
                continue
            if any(not 0 <= value <= 255 for value in values):
                add_drift("%s: header byte out of range [0, 255]" % name)
                continue
            data = bytes(values)
            blob_bytes[name] = data
            match = re.search(
                r"\b%s_len\s*=\s*(\d+)\s*;" % re.escape(name),
                exported_text)
            if match:
                compare("%s_len" % name, int(match.group(1)), len(data))
            else:
                add_drift("%s_len not found in exported header" % name)
            try:
                if name == MLP_BLOB_NAME:
                    parsed_blobs[name] = _parse_mlp_blob(name, data)
                else:
                    parsed_blobs[name] = _parse_gbdt_blob(name, data)
            except ValueError as exc:
                add_drift(str(exc))
        if "OG_EXPORTED_TOTAL_BYTES" in defines and len(blob_bytes) == len(ALL_BLOB_NAMES):
            compare("OG_EXPORTED_TOTAL_BYTES", defines["OG_EXPORTED_TOTAL_BYTES"],
                    sum(len(data) for data in blob_bytes.values()))
    else:
        header_thresholds = {}

    abi_path = root / ABI_HEADER_REL
    if abi_path.is_file():
        try:
            abi_text = abi_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            add_drift("%s unreadable (%s)" % (ABI_HEADER_REL, exc))
    abi_hash_path = root / ABI_HASH_HEADER_REL
    if abi_hash_path.is_file():
        try:
            abi_hash_text = abi_hash_path.read_text(encoding="utf-8")
            match = re.search(
                r'OG_ABI_V2_SHA256\s+"([0-9a-fA-F]+)"', abi_hash_text)
            if match:
                abi_declared_sha = match.group(1).lower()
            else:
                add_drift("OG_ABI_V2_SHA256 not found in %s" % ABI_HASH_HEADER_REL)
        except (OSError, UnicodeDecodeError) as exc:
            add_drift("%s unreadable (%s)" % (ABI_HASH_HEADER_REL, exc))

    # ---- models bundle vs header -----------------------------------------
    if isinstance(models, dict):
        compare("models.schema", models.get("schema"),
                "orthoguard-v2-web-models/1")
        source = models.get("source") if isinstance(models.get("source"), dict) else {}
        expected_source_paths = {
            "exported_header": EXPORTED_HEADER_REL,
            "abi_header": ABI_HEADER_REL,
            "features_header": FEATURES_HEADER_REL,
            "abi_hash_header": ABI_HASH_HEADER_REL,
        }
        for key, rel in expected_source_paths.items():
            compare("models.source.%s" % key, source.get(key), rel)
            path = root / rel
            expected_sha = _sha256_file(path) if path.is_file() else None
            compare("models.source.%s_sha256" % key,
                    source.get("%s_sha256" % key), expected_sha)
        compare("models.source.abi_sha256", source.get("abi_sha256"),
                abi_declared_sha)
        compare("models.thresholds", models.get("thresholds"),
                header_thresholds)

        architecture = (models.get("model_architecture")
                        if isinstance(models.get("model_architecture"), dict)
                        else {})
        compare("models.model_architecture.tier05_trees",
                architecture.get("tier05_trees"),
                defines.get("OG_EXPORTED_TIER05_TREES"))
        compare("models.model_architecture.tier1_trees",
                architecture.get("tier1_trees"),
                defines.get("OG_EXPORTED_TIER1_TREES"))
        compare("models.model_architecture.mlp_layers",
                architecture.get("mlp_layers"),
                defines.get("OG_EXPORTED_MLP_LAYERS"))
        compare("models.model_architecture.tier1_leaf_class_len",
                architecture.get("tier1_leaf_class_len"),
                len(leaf_class) if leaf_class is not None else None)
        for blob_name, parsed in parsed_blobs.items():
            compare("models.model_architecture.score_shift vs %s" % blob_name,
                    architecture.get("score_shift"), parsed["score_shift"])

        features = models.get("features")
        compare("models.features length",
                len(features) if isinstance(features, list) else None, 30)
        if abi_text is not None:
            try:
                compare("models.tier05_indices", models.get("tier05_indices"),
                        _parse_tier05_indices(abi_text))
            except ValueError as exc:
                add_drift(str(exc))

        def compare_gbdt_section(label, section, blob_name,
                                 expect_n_trees=True):
            parsed = parsed_blobs.get(blob_name)
            if parsed is None:
                add_drift("%s: blob %s unavailable" % (label, blob_name))
                return
            if not isinstance(section, dict):
                add_drift("%s: section is not a JSON object" % label)
                return
            compare("%s.name" % label, section.get("name"), blob_name)
            if expect_n_trees:
                compare("%s.n_trees" % label, section.get("n_trees"),
                        parsed["n_trees"])
            compare("%s.score_shift" % label, section.get("score_shift"),
                    parsed["score_shift"])
            trees = section.get("trees")
            if not isinstance(trees, list):
                add_drift("%s.trees is not a JSON list" % label)
                return
            compare("%s.trees length" % label, len(trees),
                    len(parsed["trees"]))
            for index, (tree, parsed_tree) in enumerate(
                    zip(trees, parsed["trees"])):
                tree_label = "%s.trees[%d]" % (label, index)
                if not isinstance(tree, dict):
                    add_drift("%s is not a JSON object" % tree_label)
                    continue
                compare("%s.tree_index" % tree_label,
                        tree.get("tree_index"), parsed_tree["tree_index"])
                compare("%s.root" % tree_label,
                        tree.get("root"), parsed_tree["root"])
                compare("%s.n_nodes" % tree_label,
                        tree.get("n_nodes"), parsed_tree["n_nodes"])
                compare("%s.nodes" % tree_label,
                        tree.get("nodes"), parsed_tree["nodes"])

        compare_gbdt_section("models.tier0_5", models.get("tier0_5"),
                             "og_model_tier0_5")
        tier1_section = models.get("tier1")
        compare_gbdt_section("models.tier1", tier1_section,
                             "og_model_tier1_eps05")
        if isinstance(tier1_section, dict):
            compare("models.tier1.leaf_class",
                    tier1_section.get("leaf_class"), leaf_class)
            compare("models.tier1.leaf_class_names",
                    tier1_section.get("leaf_class_names"),
                    {"0": "ESCALATE", "1": "CLEAR_BENIGN",
                     "2": "CLEAR_ATTACK"})
        compare_gbdt_section("models.tier1_alt_eps0",
                             models.get("tier1_alt_eps0"),
                             "og_model_tier1_eps0")

        if not isinstance(models.get("gbdt_mtd"), dict):
            add_drift("models.gbdt_mtd is not a JSON object")
        gbdt_mtd = models.get("gbdt_mtd") if isinstance(
            models.get("gbdt_mtd"), dict) else {}
        experts = gbdt_mtd.get("experts")
        compare("models.gbdt_mtd.n_experts", gbdt_mtd.get("n_experts"),
                len(experts) if isinstance(experts, list) else None)
        compare("models.gbdt_mtd.n_experts vs architecture",
                gbdt_mtd.get("n_experts"), architecture.get("mtd_experts"))
        compare("models.gbdt_mtd.n_trees_per_expert",
                gbdt_mtd.get("n_trees_per_expert"),
                defines.get("OG_EXPORTED_EXPERT_TREES"))
        compare("models.gbdt_mtd.weights vs architecture",
                gbdt_mtd.get("weights"), architecture.get("mtd_weights"))
        compare("models.gbdt_mtd.divisor vs architecture",
                gbdt_mtd.get("divisor"), architecture.get("mtd_divisor"))
        if isinstance(experts, list):
            for position, expert in enumerate(experts):
                expert_label = "models.gbdt_mtd.experts[%d]" % position
                if not isinstance(expert, dict):
                    add_drift("%s is not a JSON object" % expert_label)
                    continue
                compare("%s.expert_index" % expert_label,
                        expert.get("expert_index"), position)
                # Expert entries carry no n_trees field (the count lives
                # on gbdt_mtd.n_trees_per_expert, checked above).
                compare_gbdt_section(
                    expert_label, expert,
                    "og_model_expert_%d" % position,
                    expect_n_trees=False)

        mlp_section = models.get("tiny_mlp_int8")
        parsed_mlp = parsed_blobs.get(MLP_BLOB_NAME)
        if parsed_mlp is None:
            add_drift("models.tiny_mlp_int8: blob %s unavailable"
                      % MLP_BLOB_NAME)
        elif not isinstance(mlp_section, dict):
            add_drift("models.tiny_mlp_int8: section is not a JSON object")
        else:
            compare("models.tiny_mlp_int8.name",
                    mlp_section.get("name"), MLP_BLOB_NAME)
            compare("models.tiny_mlp_int8.kind",
                    mlp_section.get("kind"), "mlp")
            compare("models.tiny_mlp_int8.n_layers",
                    mlp_section.get("n_layers"), parsed_mlp["n_layers"])
            compare("models.tiny_mlp_int8.n_in",
                    mlp_section.get("n_in"), parsed_mlp["n_in"])
            compare("models.tiny_mlp_int8.score_shift",
                    mlp_section.get("score_shift"),
                    parsed_mlp["score_shift"])
            compare("models.tiny_mlp_int8.mean_q4",
                    mlp_section.get("mean_q4"), parsed_mlp["mean_q4"])
            compare("models.tiny_mlp_int8.inv_std_q8",
                    mlp_section.get("inv_std_q8"),
                    parsed_mlp["inv_std_q8"])
            compare("models.tiny_mlp_int8.layers",
                    mlp_section.get("layers"), parsed_mlp["layers"])

        ablation = models.get("t4_ablation") if isinstance(
            models.get("t4_ablation"), dict) else {}
        compare_gbdt_section("models.t4_ablation.vanilla",
                             ablation.get("vanilla"), "og_model_vanilla")
        compare_gbdt_section("models.t4_ablation.advtrain",
                             ablation.get("advtrain"), "og_model_advtrain")
        compare_gbdt_section("models.t4_ablation.static_gbdt",
                             ablation.get("static_gbdt"),
                             "og_model_static_gbdt")

    # ---- receipts summary vs receipts + header ---------------------------
    if isinstance(receipts, dict):
        compare("receipts.schema", receipts.get("schema"),
                "orthoguard-v2-web-receipts/1")
        compare("receipts.thresholds", receipts.get("thresholds"), {
            "tau_05": header_thresholds.get("tau_05"),
            "tau_2_gbdt": header_thresholds.get("tau_2_gbdt"),
            "tau_2_mlp": header_thresholds.get("tau_2_mlp"),
            "source": EXPORTED_HEADER_REL,
        })

        provenance = receipts.get("provenance")
        if isinstance(provenance, list):
            compare("receipts.provenance paths",
                    [entry.get("path") if isinstance(entry, dict) else None
                     for entry in provenance],
                    list(PROVENANCE_RELS))
            for entry in provenance:
                if not isinstance(entry, dict):
                    add_drift("receipts.provenance entry is not an object")
                    continue
                rel = entry.get("path")
                path = root / rel if isinstance(rel, str) else None
                expected_sha = (_sha256_file(path)
                                if path is not None and path.is_file()
                                else None)
                compare("receipts.provenance sha256 %s" % rel,
                        entry.get("sha256"), expected_sha)
        else:
            add_drift("receipts.provenance is not a JSON list")

        if isinstance(latency, dict):
            summary_latency = receipts.get("latency_10trial")
            if not isinstance(summary_latency, dict):
                add_drift("receipts.latency_10trial is not a JSON object")
            else:
                compare("receipts.latency_10trial.command",
                        summary_latency.get("command"), latency.get("command"))
                compare("receipts.latency_10trial.method",
                        summary_latency.get("method"), latency.get("method"))
                compare("receipts.latency_10trial.stats",
                        summary_latency.get("stats"), latency.get("stats"))
            lat_env = latency.get("environment") or {}
            lat_method = latency.get("method") or {}
            scope_latency = _dig(receipts, "scope", "latency") or {}
            for summary_key, source_value in (
                    ("platform", lat_env.get("platform")),
                    ("release", lat_env.get("release")),
                    ("kernel", lat_env.get("release")),
                    ("system", lat_env.get("system")),
                    ("machine", lat_env.get("machine")),
                    ("python", lat_env.get("python")),
                    ("uname", lat_env.get("uname")),
                    ("honesty", lat_env.get("honesty")),
                    ("harness_sha256", lat_env.get("harness_sha256")),
                    ("xdp_obj_sha256", lat_env.get("xdp_sha256")),
                    ("tc_obj_sha256", lat_env.get("tc_sha256")),
                    ("units", lat_method.get("units")),
                    ("trials", lat_method.get("trials")),
                    ("repeat", lat_method.get("repeat"))):
                compare("receipts.scope.latency.%s" % summary_key,
                        scope_latency.get(summary_key), source_value)

        if isinstance(t4, dict):
            summary_t4 = receipts.get("t4_5trial")
            if not isinstance(summary_t4, dict):
                add_drift("receipts.t4_5trial is not a JSON object")
            else:
                compare("receipts.t4_5trial.checks",
                        summary_t4.get("checks"), t4.get("checks"))
                compare("receipts.t4_5trial.method",
                        summary_t4.get("method"), t4.get("method"))
                for key in ("bidir", "rx_only", "measured_difference"):
                    compare("receipts.t4_5trial.stats.%s" % key,
                            _dig(summary_t4, "stats", key),
                            _dig(t4, "stats", key))

        if isinstance(live, dict):
            scope_netns = _dig(receipts, "scope", "netns_redteam") or {}
            compare("receipts.scope.netns_redteam.honesty",
                    scope_netns.get("honesty"),
                    _dig(live, "environment", "honesty"))
            compare("receipts.scope.netns_redteam.source",
                    scope_netns.get("source"), LIVE_REL)
            compare("receipts.scope.netns_redteam.t4_source",
                    scope_netns.get("t4_source"), T4_REL)
            for key in ("r1", "r2", "r3", "r4", "r5", "r6", "r7", "t4",
                        "tier1_clear_attack_views",
                        "tier1_leaf_class_provenance", "shipped_thresholds"):
                compare("receipts.live_redteam.%s" % key,
                        _dig(receipts, "live_redteam", key), live.get(key))
            shipped = live.get("shipped_thresholds") or {}
            compare("live.shipped_thresholds.tau_05 vs header",
                    shipped.get("tau_05"), header_thresholds.get("tau_05"))
            compare("live.shipped_thresholds.tau_2 vs header",
                    shipped.get("tau_2"), header_thresholds.get("tau_2_gbdt"))
            compare("live.shipped_thresholds.tau_2_mlp vs header",
                    shipped.get("tau_2_mlp"),
                    header_thresholds.get("tau_2_mlp"))

    # ---- quality_gates (recorded Gate-2) + rescore headline separation ----
    if isinstance(receipts, dict) and isinstance(full_run, dict) and isinstance(rescore_4c, dict):
        source_gate = _dig(
            full_run, "quality_gates", "gates", "gate2_cascade_recall")
        source_gate = source_gate if isinstance(source_gate, dict) else {}
        summary_gate = _dig(receipts, "quality_gates", "gates", "gate2_cascade_recall")
        summary_gate = summary_gate if isinstance(summary_gate, dict) else {}
        compare("receipts.quality_gates.source",
                _dig(receipts, "quality_gates", "source"), FULL_RUN_4A2_REL)
        compare("receipts.quality_gates.gates.gate2_cascade_recall.source",
                summary_gate.get("source"), FULL_RUN_4A2_REL)
        for key in ("recall", "target", "verdict", "f1", "short_flow_recall",
                    "tiers"):
            compare("receipts.quality_gates.gates.gate2_cascade_recall.%s" % key,
                    summary_gate.get(key), source_gate.get(key))
        if _is_finite_number(source_gate.get("recall")) and _is_finite_number(
                source_gate.get("target")):
            compare("receipts.quality_gates.gates.gate2_cascade_recall.gap",
                    summary_gate.get("gap"),
                    round(source_gate["target"] - source_gate["recall"], 6))
        summary_headline = receipts.get("cascade_headline")
        source_headline = _dig(
            rescore_4c, "table4_flow_cascade_and_operating_curve",
            "headline_cascade")
        compare("receipts.cascade_headline vs rescore 4c headline",
                summary_headline, source_headline)
        compare("receipts.cascade_headline_source",
                receipts.get("cascade_headline_source"), RESCORE_4C_REL)
        require_finite("receipts.quality_gates.gates.gate2_cascade_recall.recall",
                       summary_gate.get("recall"))
        require_finite("receipts.quality_gates.gates.gate2_cascade_recall.target",
                       summary_gate.get("target"))
        require_finite("receipts.cascade_headline.recall",
                       summary_headline.get("recall")
                       if isinstance(summary_headline, dict) else None)

    # ---- sample_flows provenance metadata + kernel_live_by_salt ----------
    if isinstance(samples, dict):
        sample_thresholds = (
            receipts.get("thresholds") if isinstance(receipts, dict) else None)
        for message in sample_flows_provenance_errors(
                samples, sample_thresholds):
            add_drift("sample_flows %s" % message)

    # ---- held-out replay (root file; frozen hash checks existence) -------
    holdout, err = _load_json_object(root / HOLDOUT_REPLAY_REL)
    if err is not None:
        add_drift("holdout %s: %s" % (HOLDOUT_REPLAY_REL, err))
    elif isinstance(holdout, dict):
        try:
            holdout_text = (root / HOLDOUT_REPLAY_REL).read_text(
                encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            add_drift("holdout %s unreadable (%s)"
                      % (HOLDOUT_REPLAY_REL, exc))
            holdout_text = None
        expected_holdout_abi = _dig(models, "source", "abi_sha256") \
            if isinstance(models, dict) else None
        if not isinstance(expected_holdout_abi, str) \
                or not expected_holdout_abi:
            expected_holdout_abi = abi_declared_sha
        for message in holdout_replay_errors(
                holdout, text=holdout_text,
                expected_abi_sha256=expected_holdout_abi):
            add_drift(message)

    # ---- caveats corpus / Gate-2 target vs rescore + full-run ------------

    caveats = None
    caveats_path = root / CAVEATS_REL
    if not caveats_path.is_file():
        add_drift("caveats file missing: %s" % CAVEATS_REL)
    else:
        try:
            caveats = parse_receipt_manifest_caveats(
                caveats_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            add_drift("%s unreadable (%s)" % (CAVEATS_REL, exc))
    if caveats is not None:
        compare("caveats.MANIFEST_CORPUS_ROWS",
                caveats.get("corpus_rows"), EXPECTED_CORPUS_ROWS)
        compare("caveats.MANIFEST_CORPUS_ROWS_FORMATTED",
                caveats.get("corpus_formatted"),
                EXPECTED_CORPUS_ROWS_FORMATTED)
        compare("caveats.GATE2_TARGET_RECALL",
                caveats.get("gate2_target"), EXPECTED_GATE2_TARGET)
        compare("caveats.RESCORE_SOURCE_PATH",
                caveats.get("rescore_source_path"), RESCORE_4B3_REL)
        compare("caveats.GATE2_TARGET_SOURCE_PATH",
                caveats.get("gate2_source_path"), FULL_RUN_4A2_REL)
        require_finite("caveats.MANIFEST_CORPUS_ROWS",
                       caveats.get("corpus_rows"))
        require_finite("caveats.GATE2_TARGET_RECALL",
                       caveats.get("gate2_target"))
    for label, rescore in (("rescore_4c", rescore_4c),
                           ("rescore_4b3", rescore_4b3)):
        if isinstance(rescore, dict):
            rows_loaded = _dig(rescore, "run", "rows_loaded")
            compare("%s.run.rows_loaded" % label, rows_loaded,
                    EXPECTED_CORPUS_ROWS)
            if caveats is not None:
                compare("%s.run.rows_loaded vs caveats corpus" % label,
                        rows_loaded, caveats.get("corpus_rows"))
            require_finite("%s.run.rows_loaded" % label, rows_loaded)
    if isinstance(full_run, dict):
        gate2_target = _dig(
            full_run, "quality_gates", "gates", "gate2_cascade_recall",
            "target")
        compare("full_run.gate2_cascade_recall.target", gate2_target,
                EXPECTED_GATE2_TARGET)
        if caveats is not None:
            compare("full_run.gate2_cascade_recall.target vs caveats "
                    "GATE2_TARGET_RECALL",
                    gate2_target, caveats.get("gate2_target"))
        require_finite("full_run.gate2_cascade_recall.target", gate2_target)

    # ---- verifier receipt vs summary ------------------------------------

    parsed_verifier = None
    verifier_path = root / VERIFIER_RECEIPT_REL
    if not verifier_path.is_file():
        add_drift("verifier receipt missing: %s" % VERIFIER_RECEIPT_REL)
    else:
        try:
            parsed_verifier = parse_verifier_receipt_text(
                verifier_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            add_drift("%s unreadable (%s)" % (VERIFIER_RECEIPT_REL, exc))
        except ValueError as exc:
            add_drift("verifier receipt parse: %s" % exc)
    if parsed_verifier is not None:
        summary_verifier = (
            receipts.get("verifier") if isinstance(receipts, dict) else None)
        if not isinstance(summary_verifier, dict):
            add_drift("receipts.verifier is not a JSON object")
        else:
            compare("receipts.verifier.source",
                    summary_verifier.get("source"), VERIFIER_RECEIPT_REL)
            summary_programs = summary_verifier.get("programs")
            if not isinstance(summary_programs, list):
                add_drift("receipts.verifier.programs is not a JSON list")
                summary_programs = []
            compare("receipts.verifier.programs length",
                    len(summary_programs),
                    len(parsed_verifier["programs"]))
            for index, expected_prog in enumerate(
                    parsed_verifier["programs"]):
                actual_prog = (
                    summary_programs[index]
                    if index < len(summary_programs) else None)
                prog_label = "receipts.verifier.programs[%d]" % index
                if not isinstance(actual_prog, dict):
                    add_drift("%s is not a JSON object" % prog_label)
                    continue
                compare("%s.index" % prog_label,
                        actual_prog.get("index"), expected_prog["index"])
                compare("%s.name" % prog_label,
                        actual_prog.get("name"), expected_prog["name"])
                compare("%s.verified_insns" % prog_label,
                        actual_prog.get("verified_insns"),
                        expected_prog["verified_insns"])
                require_finite("%s.verified_insns" % prog_label,
                               actual_prog.get("verified_insns"))
            compare("receipts.verifier.total_verified_insns",
                    summary_verifier.get("total_verified_insns"),
                    parsed_verifier["total_verified_insns"])
            require_finite("receipts.verifier.total_verified_insns",
                           summary_verifier.get("total_verified_insns"))
            if summary_programs and all(
                    isinstance(prog, dict)
                    and _is_finite_number(prog.get("verified_insns"))
                    for prog in summary_programs):
                compare("receipts.verifier.total_verified_insns vs "
                        "sum(programs)",
                        summary_verifier.get("total_verified_insns"),
                        sum(prog["verified_insns"]
                            for prog in summary_programs))

    # ---- EoT / LODO / modern scorecard -----------------------------------

    summary_eot = (
        receipts.get("eot_salt_aware") if isinstance(receipts, dict) else None)
    if isinstance(rescore_4c, dict):
        compare("receipts.eot_salt_aware vs rescore table7_eot_salt_aware",
                summary_eot, _dig(rescore_4c, "table7_eot_salt_aware"))
    for message in eot_structure_errors(summary_eot):
        add_drift("eot structure: %s" % message)

    summary_lodo = (
        receipts.get("lodo") if isinstance(receipts, dict) else None)
    if isinstance(full_run, dict):
        source_lodo = _dig(full_run, "pillar2_public_lodo")
        source_lodo = source_lodo if isinstance(source_lodo, dict) else {}
        for key in LODO_MACRO_KEYS:
            compare("receipts.lodo.%s" % key,
                    summary_lodo.get(key)
                    if isinstance(summary_lodo, dict) else None,
                    source_lodo.get(key))
        source_folds = source_lodo.get("folds")
        expected_folds = (
            [source_folds[name] for name in sorted(source_folds)]
            if isinstance(source_folds, dict) else None)
        compare("receipts.lodo.folds vs full_run pillar2_public_lodo.folds",
                summary_lodo.get("folds")
                if isinstance(summary_lodo, dict) else None,
                expected_folds)
        compare("receipts.lodo.n_folds vs full_run n_folds",
                summary_lodo.get("n_folds")
                if isinstance(summary_lodo, dict) else None,
                source_lodo.get("n_folds"))
    summary_folds = (
        summary_lodo.get("folds") if isinstance(summary_lodo, dict) else None)
    compare("receipts.lodo.n_folds vs len(folds)",
            summary_lodo.get("n_folds")
            if isinstance(summary_lodo, dict) else None,
            len(summary_folds) if isinstance(summary_folds, list) else None)
    for message in lodo_structure_errors(summary_lodo):
        add_drift("lodo structure: %s" % message)

    summary_modern = (
        receipts.get("modern_scorecard")
        if isinstance(receipts, dict) else None)
    if isinstance(rescore_4c, dict):
        compare("receipts.modern_scorecard vs rescore "
                "table6_modern_scorecard",
                summary_modern, _dig(rescore_4c, "table6_modern_scorecard"))
    compare("receipts.modern_scorecard.populated_scenarios vs "
            "scenario count",
            summary_modern.get("populated_scenarios")
            if isinstance(summary_modern, dict) else None,
            modern_scenario_count(summary_modern))
    for message in modern_structure_errors(summary_modern):
        add_drift("modern structure: %s" % message)

    # ---- lexical scan of web/src -----------------------------------------
    lexical_violations = []
    scanned_files = []
    src_dir = root / WEB_SRC_REL
    if not src_dir.is_dir():
        lexical_violations.append("%s directory not found" % WEB_SRC_REL)
    else:
        for path in sorted(p for p in src_dir.rglob("*") if p.is_file()):
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                rel = path.as_posix()
            scanned_files.append(rel)
            text = path.read_text(encoding="utf-8", errors="replace")
            lexical_violations.extend(scan_lexical_text(text, rel))

    # ---- copy.ts disclosures ---------------------------------------------
    disclosure_failures = check_copy_disclosures(root)

    # ---- optional dist -----------------------------------------------------
    dist_info = {
        "dist_checked": False,
        "dist_js_file_count": 0,
        "gzipped_js_bytes": 0,
        "dist_data_jsons": [],
        "dist_has_favicon": False,
    }
    dist_failures = []
    if dist_path is not None:
        dist_info, dist_failures = check_dist(root, dist_path)

    failures = (
        ["numeric drift: %s" % item for item in drift]
        + ["lexical violation: %s" % item for item in lexical_violations]
        + ["disclosure failure: %s" % item for item in disclosure_failures]
        + ["dist failure: %s" % item for item in dist_failures]
    )
    result = {
        "verdict": "PASS" if not failures else "FAIL",
        "root": str(root),
        "drift": drift,
        "drift_count": len(drift),
        "numeric_checks_total": checks_total[0],
        "numeric_checks_failed": checks_failed[0],
        "numeric_checks_passed": checks_total[0] - checks_failed[0],
        "lexical_violations": lexical_violations,
        "lexical_violation_count": len(lexical_violations),
        "disclosure_failures": disclosure_failures,
        "disclosure_failure_count": len(disclosure_failures),
        "dist_checked": dist_info["dist_checked"],
        "dist_failures": dist_failures,
        "dist_js_file_count": dist_info["dist_js_file_count"],
        "gzipped_js_bytes": dist_info["gzipped_js_bytes"],
        "max_gzipped_js_bytes": MAX_GZIPPED_JS_BYTES,
        "dist_data_jsons": dist_info["dist_data_jsons"],
        "dist_has_favicon": dist_info["dist_has_favicon"],
        "files_scanned": scanned_files,
        "scanned_file_count": len(scanned_files),
        "frozen_hashes": frozen_hashes,
        "failures": failures,
    }
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="W3 web audit: receipts/models vs header + receipts, "
                    "lexical scan, copy disclosures, optional dist checks")
    parser.add_argument("--root", default=None,
                        help="repository root (default: parent of scripts/)")
    parser.add_argument("--dist", default=None,
                        help="built web dist directory to check "
                             "(e.g. web/dist); skipped when omitted")
    parser.add_argument("--json", action="store_true",
                        help="emit one JSON object instead of text")
    args = parser.parse_args(argv)

    root = Path(args.root) if args.root is not None else REPO
    dist_path = None
    if args.dist is not None:
        dist_path = Path(args.dist)
        if not dist_path.is_absolute():
            dist_path = root / dist_path

    result = run_audit(root, dist_path)

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if not result["failures"] else 1

    print("== web W3 audit ==")
    print("root: %s" % root)
    print("receipts: %s" % RECEIPTS_SUMMARY_REL)
    print("models: %s" % MODELS_BUNDLE_REL)
    print("numeric checks: %d passed, %d failed"
          % (result["numeric_checks_passed"],
             result["numeric_checks_failed"]))
    print("numeric drift (%d): %s" % (result["drift_count"], result["drift"]))
    print("scanned files: %d" % result["scanned_file_count"])
    print("lexical violations (%d): %s"
          % (result["lexical_violation_count"],
             result["lexical_violations"]))
    print("disclosure failures (%d): %s"
          % (result["disclosure_failure_count"],
             result["disclosure_failures"]))
    if result["dist_checked"]:
        print("dist js files: %d" % result["dist_js_file_count"])
        print("gzipped_js_bytes: %d" % result["gzipped_js_bytes"])
        print("dist/data JSONs (%d): %s"
              % (len(result["dist_data_jsons"]), result["dist_data_jsons"]))
        print("dist favicon.svg present: %s" % result["dist_has_favicon"])
    else:
        print("dist: skipped (no --dist)")
    print("dist failures (%d): %s"
          % (len(result["dist_failures"]), result["dist_failures"]))
    print("failures: %d" % len(result["failures"]))
    if result["failures"]:
        print("WEB_W3_AUDIT: FAIL")
        return 1
    print("WEB_W3_AUDIT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
