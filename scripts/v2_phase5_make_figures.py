#!/usr/bin/env python3
"""Phase 5A (v2-next) Stage 2: six receipt-driven publication figures.

Run from the repository root (matplotlib required):

    python3 scripts/v2_phase5_make_figures.py

Outputs (``docs/receipts/v2/phase5/figures/``), each as PDF + PNG at
``dpi=300`` -- exactly six stems, 12 files, no extras::

    fig1_cascade_fpr_curves         FPR operating curve + CIA-family recall
    fig2_eot_adversarial_robustness EoT B2/B4 salt-aware results
    fig3_kernel_latency_and_verifier
                                    10-trial latency IQR + verifier insns
    fig4_lodo_and_modern_scorecard  6-fold public LODO + modern scorecard
                                    + C/Python parity
    fig5_live_redteam_summary       live R1-R6 red-team/plumbing counters
    fig6_rule3_t4_5trial_ablation   T4 5-trial sustained exfil (bidir vs RX)

Required receipts (the script fails loudly, writing NOTHING, if any is
missing or empty):
    docs/receipts/v2/phase4c/phase2-errata-rescore.json
    docs/receipts/v2/phase4c/live-redteam-metrics.json
    docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt
    docs/receipts/v2/phase4a2/phase2-full-run-eval.json
    docs/receipts/v2/phase4c/c-parity-receipt.txt
    docs/receipts/v2/phase5/latency-10trial-stats.json
    docs/receipts/v2/phase5/t4-5trial-stats.json

Anti-paperware discipline: every plotted number is read from the receipts
at runtime through strict helpers; a missing receipt or key raises
KeyError / ValueError / FileNotFoundError. Only axis/layout constants,
labels, colour choices and the literal program/family display names live
in this file -- no metric value is hardcoded.

Environment honesty (project-memory Rules 7 and 9): figures 1, 2 and 4
are offline frozen-model/rescore results; figures 5 and 6 are WSL2
NetNS veth generic-XDP + clsact-TC functional measurements; figure 3 is
``bpf_prog_test_run`` on the generic path under WSL2. None of these is a
native-XDP hardware, line-rate or Mpps claim.
"""
from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

plt.rcParams.update(
    {
        "font.family": "serif",
        "font.serif": ["DejaVu Serif"],
        "font.size": 9,
        "axes.titlesize": 9.5,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "legend.fontsize": 7,
        "figure.titlesize": 11,
    }
)

REPO = Path(__file__).resolve().parents[1]
V2 = REPO / "docs" / "receipts" / "v2"
PHASE4C = V2 / "phase4c"
PHASE4A2 = V2 / "phase4a2"
PHASE5 = V2 / "phase5"
OUT_DIR = PHASE5 / "figures"

PHASE4C_RESCORE = PHASE4C / "phase2-errata-rescore.json"
PHASE4C_LIVE = PHASE4C / "live-redteam-metrics.json"
PHASE4C_BPF = PHASE4C / "bpf-build-verifier-harness-receipt.txt"
PHASE4A2_FULL = PHASE4A2 / "phase2-full-run-eval.json"
PHASE4C_CPARITY = PHASE4C / "c-parity-receipt.txt"
PHASE5_LATENCY = PHASE5 / "latency-10trial-stats.json"
PHASE5_T4 = PHASE5 / "t4-5trial-stats.json"

# (key, path, kind, receipt label used in provenance/footer text)
INPUTS = (
    ("rescore", PHASE4C_RESCORE, "json",
     "docs/receipts/v2/phase4c/phase2-errata-rescore.json"),
    ("live", PHASE4C_LIVE, "json",
     "docs/receipts/v2/phase4c/live-redteam-metrics.json"),
    ("bpf", PHASE4C_BPF, "text",
     "docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt"),
    ("full_eval", PHASE4A2_FULL, "json",
     "docs/receipts/v2/phase4a2/phase2-full-run-eval.json"),
    ("cparity", PHASE4C_CPARITY, "text",
     "docs/receipts/v2/phase4c/c-parity-receipt.txt"),
    ("latency", PHASE5_LATENCY, "json",
     "docs/receipts/v2/phase5/latency-10trial-stats.json"),
    ("t4", PHASE5_T4, "json",
     "docs/receipts/v2/phase5/t4-5trial-stats.json"),
)
RECEIPT_LABEL = {k: label for k, _p, _kind, label in INPUTS}
RECEIPT_KIND = {k: kind for k, _p, kind, _label in INPUTS}

FIGURE_STEMS = (
    ("fig1", "fig1_cascade_fpr_curves"),
    ("fig2", "fig2_eot_adversarial_robustness"),
    ("fig3", "fig3_kernel_latency_and_verifier"),
    ("fig4", "fig4_lodo_and_modern_scorecard"),
    ("fig5", "fig5_live_redteam_summary"),
    ("fig6", "fig6_rule3_t4_5trial_ablation"),
)

OKABE_ITO = {
    "black": "#000000",
    "orange": "#E69F00",
    "sky_blue": "#56B4E9",
    "bluish_green": "#009E73",
    "yellow": "#F0E442",
    "blue": "#0072B2",
    "vermilion": "#D55E00",
    "reddish_purple": "#CC79A7",
}

MODEL_LABELS = {
    "og_v2_gbdt_mtd": "OG-Bidir GBDT-MTD",
    "og_v2_nomtd": "OG NoMTD",
    "tiny_mlp_int8": "TinyMLP int8",
    "static_gbdt": "Static GBDT",
    "vanilla": "Vanilla XDP",
    "advtrain": "AdvTrain",
    "tier0_5": "Tier-0.5",
    "teacher": "Teacher",
}

# schema_v2.py family codes: 1=AVAILABILITY_DOS,
# 2=CONFIDENTIALITY_EXFIL_C2, 3=INTEGRITY_SCAN_ABUSE.
FAMILY_LABELS = {
    "1": "Availability\n(DoS)",
    "2": "Confidentiality\n(exfil/C2)",
    "3": "Integrity\n(scan/abuse)",
}

PATH_LABELS = {
    "entry_cached_drop": "entry cached drop",
    "entry_cached_pass(amortized)": "entry cached pass (amortized)",
    "tier05": "Tier-0.5",
    "tier1_clear_benign": "Tier-1 clear benign",
    "tier1_to_t2_gbdt_mtd": "Tier-1 -> Tier-2 GBDT-MTD",
    "tier1_to_t2_tinymlp": "Tier-1 -> Tier-2 TinyMLP",
    "tc_egress": "TC egress",
}

PROGRAM_LABELS = {
    "xdp_og_v2_entry": "xdp entry",
    "xdp_og_v2_t05": "xdp Tier-0.5",
    "xdp_og_v2_tier1": "xdp Tier-1",
    "xdp_og_v2_gbdt": "xdp Tier-2 GBDT",
    "xdp_og_v2_mlp": "xdp Tier-2 MLP",
    "tc_og_v2_egress": "tc egress",
    "og_v2_dns_scan_cb": "dns scan cb",
    "og_v2_dns_ent_cb": "dns ent cb",
    "og_v2_tls_ext_cb": "tls ext cb",
}


# ---------------------------------------------------------------------------
# strict receipt access helpers
# ---------------------------------------------------------------------------
def _dig(data, keys, where):
    """Walk exact keys/indices; raise KeyError with full context."""
    cur = data
    walked = []
    for key in keys:
        walked.append(str(key))
        if isinstance(cur, dict):
            if key not in cur:
                raise KeyError(
                    "%s: missing key %r (path %s; available keys: %s)" % (
                        where, key, ".".join(walked),
                        sorted(str(k) for k in cur)[:12]))
            cur = cur[key]
        elif isinstance(cur, list):
            try:
                idx = int(key)
            except (TypeError, ValueError):
                raise KeyError(
                    "%s: non-integer list index %r at %s" % (
                        where, key, ".".join(walked)))
            if idx < 0 or idx >= len(cur):
                raise KeyError(
                    "%s: list index %d out of range at %s (len=%d)" % (
                        where, idx, ".".join(walked), len(cur)))
            cur = cur[idx]
        else:
            raise KeyError(
                "%s: cannot descend into %s at %s" % (
                    where, type(cur).__name__, ".".join(walked)))
    return cur


def _num(value, where):
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or (isinstance(value, float) and not math.isfinite(value))):
        raise ValueError("%s: expected finite number, got %r" % (
            where, value))
    return float(value)


def _get_num(data, keys, where):
    return _num(_dig(data, keys, where), where + "." + ".".join(
        str(k) for k in keys))


def _get_int(data, keys, where):
    v = _get_num(data, keys, where)
    if int(v) != v:
        raise ValueError("%s.%s: expected integer, got %r" % (
            where, ".".join(str(k) for k in keys), v))
    return int(v)


def _require_list(value, where):
    if not isinstance(value, list) or not value:
        raise ValueError("%s: expected a non-empty list, got %r" % (
            where, type(value).__name__))
    return value


def _require_dict(value, where):
    if not isinstance(value, dict) or not value:
        raise ValueError("%s: expected a non-empty mapping, got %r" % (
            where, type(value).__name__))
    return value


def _optional_num(data, keys):
    try:
        return _get_num(data, keys, "optional")
    except (KeyError, ValueError):
        return None


def _load_inputs():
    missing = []
    for _key, path, _kind, label in INPUTS:
        if not path.is_file() or path.stat().st_size == 0:
            missing.append(label)
    if missing:
        for label in missing:
            print("MISSING REQUIRED FIGURE INPUT: %s" % label,
                  file=sys.stderr)
        print(
            "Generate phase5 stats first (python3 "
            "scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness); "
            "no figure was written.", file=sys.stderr)
        return None
    loaded = {}
    for key, path, kind, _label in INPUTS:
        text = path.read_text(encoding="utf-8")
        if kind == "json":
            try:
                loaded[key] = json.loads(text)
            except ValueError as exc:
                raise ValueError(
                    "%s: invalid JSON: %s" % (path, exc))
        else:
            loaded[key] = text
    return loaded


def _footer(fig, text):
    fig.text(0.006, 0.008, text, ha="left", va="bottom", fontsize=6.2,
             color="#333333", wrap=True)


# ---------------------------------------------------------------------------
# receipt text parsers
# ---------------------------------------------------------------------------
def parse_verifier_insns(text, where):
    """Parse the six per-program verifier counts and cross-check them."""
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
        if found is None:
            raise ValueError(
                "%s: no 'processed N insns' line after prog %r" % (
                    where, name))
        entries.append({"name": name, "insns": found})
    summary = {
        int(i): int(n)
        for i, n in re.findall(
            r"program\[(\d+)\]: verified insns=(\d+)", text)
    }
    if not entries:
        raise ValueError("%s: no program load logs found" % where)
    if sorted(summary.keys()) != list(range(len(entries))):
        raise ValueError(
            "%s: verifier summary indices %r do not match %d load-log "
            "programs" % (where, sorted(summary.keys()), len(entries)))
    for idx, entry in enumerate(entries):
        if summary[idx] != entry["insns"]:
            raise ValueError(
                "%s: program[%d] summary insns=%d != load-log %r insns=%d"
                % (where, idx, summary[idx], entry["name"],
                   entry["insns"]))
        if entry["insns"] <= 0:
            raise ValueError(
                "%s: non-positive verified insns for %s" % (
                    where, entry["name"]))
    return entries


def parse_c_parity(text, where):
    """Parse the C vs Python parity receipt lines."""
    models = []
    model_re = re.compile(
        r"^\s*([A-Za-z0-9_]+)\s+rows=(\d+)\s+mismatches=(\d+)\s*$")
    for line in text.splitlines():
        m = model_re.match(line)
        if m:
            models.append({
                "model": m.group(1),
                "rows": int(m.group(2)),
                "mismatches": int(m.group(3)),
            })
    total_m = re.search(
        r"TOTAL comparisons=(\d+)\s+mismatches=(\d+)", text)
    status_m = re.search(r"C_PARITY:\s*([A-Z]+)", text)
    if not models:
        raise ValueError("%s: no per-model parity rows found" % where)
    if total_m is None:
        raise ValueError("%s: no TOTAL comparisons line found" % where)
    if status_m is None:
        raise ValueError("%s: no C_PARITY status line found" % where)
    return {
        "models": models,
        "total_comparisons": int(total_m.group(1)),
        "total_mismatches": int(total_m.group(2)),
        "status": status_m.group(1),
    }


# ---------------------------------------------------------------------------
# fig1: FPR operating curve + CIA-family recall (phase4c rescore)
# ---------------------------------------------------------------------------
def fig1_fpr_family(rescore):
    where = RECEIPT_LABEL["rescore"]
    base = ("table4_flow_cascade_and_operating_curve",)
    curve = _require_dict(_dig(
        rescore, base + ("operating_curve_strict_tier2",), where),
        where + ".table4.operating_curve_strict_tier2")
    targets = []
    for tkey, tval in curve.items():
        cal_fpr = _get_num(tval, ("target_cal_fpr",), where + "." + tkey)
        models = _require_dict(
            _dig(tval, ("models",), where + "." + tkey),
            where + "." + tkey + ".models")
        targets.append((cal_fpr, tkey, tval, models))
    targets.sort(key=lambda item: item[0])
    model_names = list(targets[0][3].keys())
    for _cal, tkey, _tval, models in targets:
        if set(models.keys()) != set(model_names):
            raise ValueError(
                "%s: model set differs for %s: %r vs %r" % (
                    where, tkey, sorted(models.keys()),
                    sorted(model_names)))
    colors = [OKABE_ITO["blue"], OKABE_ITO["vermilion"],
              OKABE_ITO["bluish_green"], OKABE_ITO["orange"],
              OKABE_ITO["reddish_purple"]]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(10.8, 4.5),
        gridspec_kw={"width_ratios": [1.15, 1.0]})
    for mi, model in enumerate(model_names):
        xs, ys = [], []
        for cal_fpr, tkey, _tval, models in targets:
            mm = _require_dict(
                _dig(models, (model,), where + "." + tkey),
                where + "." + tkey + ".models." + model)
            xs.append(cal_fpr * 100.0)
            ys.append(_get_num(
                mm, ("recall",),
                where + "." + tkey + ".models." + model))
        ax1.plot(
            xs, ys, marker="o", linewidth=1.8, markersize=5.5,
            color=colors[mi % len(colors)],
            label=MODEL_LABELS.get(model, model))
    ax1.set_xlabel("Calibration target benign FPR (%)")
    ax1.set_ylabel("Cascade recall")
    ax1.set_title("Operating-curve sweep (strict Tier-2)")
    ax1.grid(True, alpha=0.3)
    ax1.legend(loc="lower right")
    xmin = min(t[0] for t in targets) * 100.0
    xmax = max(t[0] for t in targets) * 100.0
    ax1.set_xlim(xmin - 0.08, xmax + 0.08)

    fam = _require_dict(_dig(
        rescore, base + ("headline_cascade", "per_cia_family_recall"),
        where), where + ".table4.headline_cascade.per_cia_family_recall")
    fkeys = sorted(
        fam.keys(),
        key=lambda k: (int(k) if str(k).isdigit() else 10 ** 6, str(k)))
    fvals, flabels, fnotes = [], [], []
    for fk in fkeys:
        row = _require_dict(
            _dig(fam, (fk,), where), where + ".per_cia_family_recall." + fk)
        fvals.append(_get_num(
            row, ("recall",), where + ".per_cia_family_recall." + fk))
        n = _optional_num(row, ("attacks",))
        if n is None:
            n = _optional_num(row, ("n",))
        flabels.append(FAMILY_LABELS.get(str(fk), "family %s" % fk))
        fnotes.append("" if n is None else "(n=%d)" % int(n))
    x = np.arange(len(fkeys))
    bars = ax2.bar(x, fvals, color=OKABE_ITO["sky_blue"],
                   edgecolor="#333333", linewidth=0.6)
    for bar, val, note in zip(bars, fvals, fnotes):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            min(1.02, val + 0.025),
            "%.3f\n%s" % (val, note), ha="center", va="bottom",
            fontsize=7)
    ax2.set_xticks(x)
    ax2.set_xticklabels(flabels, fontsize=7)
    ax2.set_ylim(0, 1.12)
    ax2.set_ylabel("Cascade recall")
    ax2.set_title("Headline cascade recall by CIA family")
    ax2.grid(True, axis="y", alpha=0.3)

    fig.suptitle(
        "Phase 4C errata rescore: FPR operating curve and per-CIA-family "
        "recall")
    _footer(
        fig,
        "Source: %s (table4_flow_cascade_and_operating_curve; sweep "
        "target calibration FPR %.2f-%.2f%%). Offline frozen-model rescore: "
        "no live measurement; thresholds/threshold provenance are recorded "
        "in the receipt." % (RECEIPT_LABEL["rescore"], xmin, xmax))
    fig.tight_layout(rect=[0, 0.045, 1, 0.94])
    return fig, FIGURE_STEMS[0][1]


# ---------------------------------------------------------------------------
# fig2: EoT B2/B4 salt-aware (phase4c rescore table7)
# ---------------------------------------------------------------------------
EOT_VARIANT_ORDER = (
    "og_v2_gbdt_mtd.salt_known",
    "og_v2_gbdt_mtd.salt_unaware",
    "og_v2_nomtd",
    "tiny_mlp_int8",
    "static_gbdt",
    "vanilla",
    "advtrain",
)


def _eot_variants(budget_data, where):
    models = _require_dict(
        _dig(budget_data, ("models",), where), where + ".models")
    out = {}
    for mname, mv in models.items():
        if not isinstance(mv, dict):
            raise ValueError(
                "%s.models.%s: expected mapping, got %r" % (
                    where, mname, type(mv).__name__))
        if mname == "og_v2_gbdt_mtd" and (
                "salt_known" in mv or "salt_unaware" in mv):
            for sub in ("salt_known", "salt_unaware"):
                if sub not in mv or not isinstance(mv[sub], dict):
                    raise ValueError(
                        "%s.models.og_v2_gbdt_mtd: missing %r mapping" % (
                            where, sub))
                key = mname + "." + sub
                label = "%s (%s)" % (
                    MODEL_LABELS.get(mname, mname),
                    sub.replace("_", "-"))
                out[key] = (label, mv[sub])
        else:
            out[mname] = (MODEL_LABELS.get(mname, mname), mv)
    return out


def fig2_eot(rescore):
    where = RECEIPT_LABEL["rescore"]
    t7 = _require_dict(
        _dig(rescore, ("table7_eot_salt_aware",), where),
        where + ".table7_eot_salt_aware")
    budgets = [b for b in ("B2", "B4") if b in t7]
    if budgets != ["B2", "B4"]:
        raise ValueError(
            "%s.table7: expected B2 and B4 budgets, got %r" % (
                where, sorted(t7.keys())))
    per_budget = {}
    for b in budgets:
        bdata = _require_dict(
            _dig(t7, (b,), where), where + ".table7." + b)
        per_budget[b] = _eot_variants(bdata, where + ".table7." + b)
    keys = [k for k in EOT_VARIANT_ORDER
            if all(k in per_budget[b] for b in budgets)]
    extra = sorted(set(per_budget[budgets[0]]) - set(keys))
    for b in budgets:
        if set(per_budget[b].keys()) != set(per_budget[budgets[0]].keys()):
            raise ValueError(
                "%s.table7: variant sets differ between budgets" % where)
    keys.extend(extra)
    if not keys:
        raise ValueError("%s.table7: no model variants to plot" % where)

    panels = (
        ("roc_auc_adv", "roc_auc_clean", "ROC-AUC"),
        ("det_rate_adv_at_thr", "det_rate_clean_at_thr",
         "Detection rate at calibrated threshold"),
        ("fpr_adv_at_thr", "fpr_clean_at_thr",
         "FPR at calibrated threshold"),
    )
    fig, axes = plt.subplots(
        len(budgets), len(panels), figsize=(14.2, 7.2), sharex=True)
    if len(budgets) == 1:
        axes = np.array([axes])
    x = np.arange(len(keys))
    width = 0.38
    for bi, b in enumerate(budgets):
        bdata = _dig(t7, (b,), where)
        eps_frac = _get_num(bdata, ("eps_frac",), where + "." + b)
        chaff_max = _get_int(bdata, ("chaff_max",), where + "." + b)
        for pi, (k_adv, k_clean, title) in enumerate(panels):
            ax = axes[bi][pi]
            adv, clean = [], []
            for k in keys:
                metrics = per_budget[b][k][1]
                adv.append(_get_num(
                    metrics, (k_adv,),
                    where + ".table7." + b + "." + k))
                clean.append(_get_num(
                    metrics, (k_clean,),
                    where + ".table7." + b + "." + k))
            ax.bar(x - width / 2.0, adv, width,
                   color=OKABE_ITO["vermilion"],
                   label="adaptive attack probe")
            ax.bar(x + width / 2.0, clean, width,
                   color=OKABE_ITO["blue"], label="clean probe")
            ax.set_ylim(0, 1.05)
            ax.set_title("%s (eps=%.2f, chaff<=%d) - %s" % (
                b, eps_frac, chaff_max, title))
            ax.grid(True, axis="y", alpha=0.3)
            if bi == len(budgets) - 1:
                ax.set_xticks(x)
                ax.set_xticklabels(
                    [per_budget[b][k][0] for k in keys],
                    rotation=32, ha="right", fontsize=7)
    handles = [
        Patch(facecolor=OKABE_ITO["vermilion"], label="adaptive attack probe"),
        Patch(facecolor=OKABE_ITO["blue"], label="clean probe"),
    ]
    fig.legend(handles, ["adaptive attack probe", "clean probe"],
               loc="upper center", ncol=2, frameon=False,
               bbox_to_anchor=(0.5, 0.965))
    sample = _require_dict(
        _dig(t7, ("sample",), where), where + ".table7.sample")
    n_attack = _get_int(sample, ("n_attack",), where + ".table7.sample")
    n_benign = _get_int(sample, ("n_benign",), where + ".table7.sample")
    stat = _dig(t7, ("statistic",), where)
    fig.suptitle(
        "EoT salt-aware attacker: B2 and B4 budgets (statistic=%s, "
        "n_attack=%d, n_benign=%d)" % (stat, n_attack, n_benign), y=0.995)
    _footer(
        fig,
        "Source: %s (table7_eot_salt_aware). Offline frozen-model EoT "
        "evaluation on the test split; no live claim. OG-Bidir is split "
        "into salt-known and salt-unaware rows as recorded in the receipt."
        % RECEIPT_LABEL["rescore"])
    fig.tight_layout(rect=[0, 0.05, 1, 0.92])
    return fig, FIGURE_STEMS[1][1]


# ---------------------------------------------------------------------------
# fig3: 10-trial latency IQR + verifier insns
# ---------------------------------------------------------------------------
def fig3_latency_insns(latency, bpf_text):
    where = RECEIPT_LABEL["latency"]
    paths = _require_list(
        _dig(latency, ("method", "paths"), where),
        where + ".method.paths")
    checks = _require_dict(
        _dig(latency, ("checks",), where), where + ".checks")
    checks_ok = _dig(checks, ("ok",), where + ".checks")
    if checks_ok is not True:
        raise ValueError(
            "%s: checks.ok is %r; refusing to plot a failed latency "
            "receipt" % (where, checks_ok))
    trials = _get_int(latency, ("method", "trials"), where)
    stats = _require_dict(_dig(latency, ("stats",), where), where + ".stats")
    entries = []
    for path in paths:
        s = _require_dict(
            _dig(stats, (path,), where), where + ".stats." + str(path))
        n = _get_int(s, ("n",), where + ".stats." + str(path))
        if n != trials:
            raise ValueError(
                "%s: stats[%r].n=%d != method.trials=%d" % (
                    where, path, n, trials))
        vals = {}
        for key in ("min", "p25", "median", "p75", "p95", "max", "iqr"):
            vals[key] = _get_num(
                s, (key,), where + ".stats." + str(path))
        if not (vals["min"] <= vals["p25"] <= vals["median"]
                <= vals["p75"] <= vals["p95"] <= vals["max"]):
            raise ValueError(
                "%s: non-monotone quantiles for %s: %r" % (
                    where, path, vals))
        expected_iqr = vals["p75"] - vals["p25"]
        if abs(vals["iqr"] - expected_iqr) > 1e-5 + 1e-9 * abs(expected_iqr):
            raise ValueError(
                "%s: inconsistent iqr for %s: iqr=%r p75-p25=%r" % (
                    where, path, vals["iqr"], expected_iqr))
        entries.append((str(path), vals))
    repeat = _get_int(latency, ("method", "repeat"), where)
    honesty = _dig(latency, ("environment", "honesty"), where)

    programs = parse_verifier_insns(bpf_text, RECEIPT_LABEL["bpf"])

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(12.6, 5.0),
        gridspec_kw={"width_ratios": [1.35, 1.0]})
    y = np.arange(len(entries))
    for idx, (path, v) in enumerate(entries):
        ax1.plot([v["min"], v["max"]], [idx, idx], color="#888888",
                 linewidth=1.0, zorder=1)
        ax1.plot([v["p25"], v["p75"]], [idx, idx], color=OKABE_ITO["blue"],
                 linewidth=7.0, solid_capstyle="butt", alpha=0.55,
                 zorder=2)
        ax1.plot([v["median"]], [idx], marker="o",
                 color=OKABE_ITO["blue"], markersize=6, zorder=4)
        ax1.plot([v["p95"]], [idx], marker="|",
                 color=OKABE_ITO["vermilion"], markersize=11,
                 markeredgewidth=2.0, zorder=4)
        ax1.text(v["max"] * 1.10, idx,
                 "med %s / IQR %s" % (
                     _fmt_num_fig(v["median"]), _fmt_num_fig(v["iqr"])),
                 va="center", fontsize=6.8)
    ax1.set_xscale("log")
    ax1.set_yticks(y)
    ax1.set_yticklabels(
        [PATH_LABELS.get(p, p) for p, _v in entries])
    ax1.invert_yaxis()
    ax1.set_xlabel("ns/pkt (log scale, harness-reported)")
    ax1.set_title(
        "Latency: median, IQR bar, min-max whisker, p95 (%d trials, "
        "repeat=%d)" % (trials, repeat))
    ax1.grid(True, axis="x", which="both", alpha=0.25)
    handles = [
        Line2D([0], [0], marker="o", color=OKABE_ITO["blue"], lw=0,
               markersize=6, label="median"),
        Line2D([0], [0], color=OKABE_ITO["blue"], lw=7, alpha=0.55,
               label="IQR (p25-p75)"),
        Line2D([0], [0], color="#888888", lw=1.0, label="min-max"),
        Line2D([0], [0], marker="|", color=OKABE_ITO["vermilion"], lw=0,
               markersize=10, markeredgewidth=2, label="p95"),
    ]
    ax1.legend(handles=handles, loc="lower right", fontsize=7, ncol=2)

    xs = np.arange(len(programs))
    ins = [p["insns"] for p in programs]
    program_colors = (
        OKABE_ITO["bluish_green"], OKABE_ITO["sky_blue"],
        OKABE_ITO["orange"], OKABE_ITO["vermilion"],
        OKABE_ITO["reddish_purple"], OKABE_ITO["blue"],
    )
    bars = ax2.bar(
        xs, ins,
        color=[program_colors[i % len(program_colors)]
               for i in range(len(programs))])
    ax2.set_yscale("log")
    for bar, val in zip(bars, ins):
        ax2.text(bar.get_x() + bar.get_width() / 2.0, val * 1.18,
                 "%s" % format(val, ","), ha="center", va="bottom",
                 fontsize=7)
    ax2.set_xticks(xs)
    ax2.set_xticklabels(
        [PROGRAM_LABELS.get(p["name"], p["name"]).replace(" ", "\n", 1)
         for p in programs], fontsize=7)
    ax2.set_ylim(1, max(ins) * 3.0)
    ax2.set_ylabel("verified instructions (log scale)")
    ax2.set_title("Verifier processed instructions (phase4c harness)")
    ax2.grid(True, axis="y", which="both", alpha=0.25)

    fig.suptitle(
        "Kernel-path latency distribution (%d trials) and verifier "
        "instruction counts" % trials)
    _footer(
        fig,
        "Sources: %s; %s. Honesty: %s. Verifier counts are parsed from the "
        "harness load logs and cross-checked against program[i] summary "
        "lines." % (RECEIPT_LABEL["latency"], RECEIPT_LABEL["bpf"], honesty))
    fig.tight_layout(rect=[0, 0.06, 1, 0.94])
    return fig, FIGURE_STEMS[2][1]


def _fmt_num_fig(value):
    if float(value).is_integer():
        return "%.0f" % value
    return "%.1f" % value


# ---------------------------------------------------------------------------
# fig4: 6-fold LODO + modern scorecard + C-parity
# ---------------------------------------------------------------------------
SCORECARD_FIELDS = (
    (("compound", "any_modern_attack_rate"), "compound attack rate"),
    (("compound", "any_modern_benign_fpr"), "compound benign FPR"),
    (("dns_tunnel_vs_cdn", "tunnel_e2e_rate"), "DNS tunnel e2e rate"),
    (("dns_tunnel_vs_cdn", "tunnel_tier05_rate"),
     "DNS tunnel Tier-0.5 rate"),
    (("dns_tunnel_vs_cdn", "cdn_dns_e2e_fpr"), "CDN DNS e2e FPR"),
    (("bulk_exfil_vs_chunked_upload", "exfil_e2e_rate"),
     "bulk exfil e2e rate"),
    (("bulk_exfil_vs_chunked_upload", "chunked_upload_e2e_fpr"),
     "chunked upload e2e FPR"),
    (("compound_and_modern_dos", "slowloris"), "slowloris (modern DoS)"),
    (("compound_and_modern_dos", "rudy"), "RUDY (modern DoS)"),
    (("compound_and_modern_dos", "slowread"), "slowread (modern DoS)"),
    (("compound_and_modern_dos", "http2_rapid_reset"), "HTTP/2 rapid reset"),
    (("compound_and_modern_dos", "https_c2_beacon"), "HTTPS C2 beacon"),
    (("compound_and_modern_dos", "keepalive_mimicry"),
     "keepalive mimicry"),
    (("extra_regimes", "cred_stuffing_api"), "credential stuffing"),
    (("extra_regimes", "http_sqli_abuse"), "HTTP SQLi abuse"),
    (("extra_regimes", "reverse_shell_dump"), "reverse shell dump"),
    (("extra_regimes", "syn_ack_udp_flood"), "SYN-ACK/UDP flood"),
    (("portscan_regimes", "fast_recall"), "portscan fast recall"),
    (("portscan_regimes", "stealth_recall"), "portscan stealth recall"),
    (("keepalive_survival",), "keepalive survival"),
)


def fig4_lodo_scorecard(full_eval, rescore, cparity_text):
    where_eval = RECEIPT_LABEL["full_eval"]
    lodo = _require_dict(
        _dig(full_eval, ("pillar2_public_lodo",), where_eval),
        where_eval + ".pillar2_public_lodo")
    folds = _require_dict(
        _dig(lodo, ("folds",), where_eval),
        where_eval + ".pillar2_public_lodo.folds")
    n_folds = _get_int(
        lodo, ("n_folds",), where_eval + ".pillar2_public_lodo")
    if n_folds != len(folds):
        raise ValueError(
            "%s: n_folds=%d but folds has %d entries" % (
                where_eval, n_folds, len(folds)))

    def _fold_num(key):
        m = re.search(r"(\d+)$", str(key))
        return (int(m.group(1)) if m else 10 ** 6, str(key))

    fold_keys = sorted(folds.keys(), key=_fold_num)
    f_labels, t_rec, s_rec, t_auc, s_auc = [], [], [], [], []
    for fk in fold_keys:
        f = _require_dict(
            _dig(folds, (fk,), where_eval),
            where_eval + ".folds." + fk)
        datasets = _require_list(
            _dig(f, ("lodo_test",), where_eval),
            where_eval + ".folds." + fk + ".lodo_test")
        f_labels.append("+".join(str(d) for d in datasets))
        t_rec.append(_get_num(
            f, ("teacher", "recall_at_operating_point"), where_eval))
        s_rec.append(_get_num(
            f, ("tier0_5", "recall_at_operating_point"), where_eval))
        t_auc.append(_get_num(
            f, ("teacher", "roc_auc"), where_eval))
        s_auc.append(_get_num(
            f, ("tier0_5", "roc_auc"), where_eval))
    macro_t_rec = _get_num(
        lodo, ("macro_recall_at_operating_point_teacher",), where_eval)
    macro_t_auc = _get_num(lodo, ("macro_roc_auc_teacher",), where_eval)
    macro_s_auc = _get_num(lodo, ("macro_roc_auc_tier0_5",), where_eval)
    macro_t_pr = _get_num(lodo, ("macro_pr_auc_teacher",), where_eval)

    where_res = RECEIPT_LABEL["rescore"]
    sc = _require_dict(
        _dig(rescore, ("table6_modern_scorecard",), where_res),
        where_res + ".table6_modern_scorecard")
    sc_vals, sc_labels = [], []
    for keys, label in SCORECARD_FIELDS:
        sc_vals.append(_get_num(sc, keys, where_res + ".table6_modern_scorecard"))
        sc_labels.append(label)
    tau05 = _get_int(sc, ("tau_05",), where_res)
    tau2 = sc.get("tau_2")
    e2e_rule = _dig(sc, ("e2e_rule",), where_res)

    parity = parse_c_parity(cparity_text, RECEIPT_LABEL["cparity"])

    fig = plt.figure(figsize=(14.0, 10.4))
    gs = fig.add_gridspec(
        3, 2, height_ratios=[1.0, 1.0, 0.72], width_ratios=[1.35, 1.0],
        hspace=0.58, wspace=0.30)
    ax_rec = fig.add_subplot(gs[0, 0])
    ax_auc = fig.add_subplot(gs[1, 0])
    ax_sc = fig.add_subplot(gs[0:2, 1])
    ax_par = fig.add_subplot(gs[2, :])

    x = np.arange(len(fold_keys))
    w = 0.38
    ax_rec.bar(x - w / 2.0, t_rec, w, color=OKABE_ITO["blue"],
               label="Teacher")
    ax_rec.bar(x + w / 2.0, s_rec, w, color=OKABE_ITO["orange"],
               label="Tier-0.5")
    ax_rec.set_ylim(0, 1.08)
    ax_rec.set_xticks(x)
    ax_rec.set_xticklabels(f_labels, rotation=18, ha="right", fontsize=6.8)
    ax_rec.set_ylabel("Recall at operating point")
    ax_rec.set_title(
        "%d-fold public LODO: recall at operating point (macro teacher "
        "%.3f)" % (n_folds, macro_t_rec))
    ax_rec.grid(True, axis="y", alpha=0.3)
    ax_rec.legend(loc="upper right", fontsize=7)

    ax_auc.bar(x - w / 2.0, t_auc, w, color=OKABE_ITO["blue"],
               label="teacher ROC-AUC (macro %.3f)" % macro_t_auc)
    ax_auc.bar(x + w / 2.0, s_auc, w, color=OKABE_ITO["orange"],
               label="Tier-0.5 ROC-AUC (macro %.3f)" % macro_s_auc)
    ax_auc.set_ylim(0, 1.08)
    ax_auc.set_xticks(x)
    ax_auc.set_xticklabels(f_labels, rotation=18, ha="right", fontsize=6.8)
    ax_auc.set_ylabel("ROC-AUC")
    ax_auc.set_title(
        "LODO ROC-AUC per held-out dataset (macro teacher PR-AUC %.3f)"
        % macro_t_pr)
    ax_auc.grid(True, axis="y", alpha=0.3)
    ax_auc.legend(loc="upper right", fontsize=7)

    y = np.arange(len(sc_labels))
    ax_sc.barh(y, sc_vals, color=OKABE_ITO["bluish_green"],
               edgecolor="#333333", linewidth=0.4)
    ax_sc.set_yticks(y)
    ax_sc.set_yticklabels(sc_labels, fontsize=6.9)
    ax_sc.invert_yaxis()
    ax_sc.set_xlim(0, 1.05)
    for yi, val in zip(y, sc_vals):
        ax_sc.text(min(1.03, val + 0.012), yi, "%.3f" % val,
                   va="center", fontsize=6.5)
    ax_sc.set_xlabel("rate")
    ax_sc.set_title(
        "Modern holdout scorecard (tau_05=%d, tau_2=%s)\nrule: %s" % (
            tau05, str(tau2), e2e_rule), fontsize=8.2)
    ax_sc.grid(True, axis="x", alpha=0.3)

    pmodels = parity["models"]
    pm_names = [m["model"] for m in pmodels]
    pm_rows = [m["rows"] for m in pmodels]
    pm_mis = [m["mismatches"] for m in pmodels]
    px = np.arange(len(pmodels))
    bars = ax_par.bar(
        px, pm_rows, color=OKABE_ITO["sky_blue"],
        edgecolor="#333333", linewidth=0.5)
    max_rows = max(pm_rows)
    ax_par.set_ylim(0, max_rows * 1.28)
    for bar, row, mis in zip(bars, pm_rows, pm_mis):
        ax_par.text(
            bar.get_x() + bar.get_width() / 2.0, row + max_rows * 0.03,
            "mismatches=%d" % mis, ha="center", va="bottom", fontsize=6.6)
    ax_par.set_xticks(px)
    ax_par.set_xticklabels(pm_names, rotation=22, ha="right", fontsize=6.8)
    ax_par.set_ylabel("rows compared per model")
    ax_par.set_title(
        "C vs Python evaluator parity: %d models, TOTAL comparisons=%d, "
        "mismatches=%d, C_PARITY=%s" % (
            len(pmodels), parity["total_comparisons"],
            parity["total_mismatches"], parity["status"]))
    ax_par.grid(True, axis="y", alpha=0.3)

    fig.suptitle(
        "%d-fold public LODO, modern holdout scorecard, and C/Python "
        "parity" % n_folds)
    _footer(
        fig,
        "Sources: %s (pillar2_public_lodo); %s "
        "(table6_modern_scorecard); %s. LODO excludes og_modern_cia "
        "(quarantine recorded in the receipt). All figures are offline "
        "frozen-model/fixture measurements, not live claims." % (
            RECEIPT_LABEL["full_eval"], RECEIPT_LABEL["rescore"],
            RECEIPT_LABEL["cparity"]))
    fig.subplots_adjust(top=0.93, bottom=0.075, left=0.065, right=0.985)
    return fig, FIGURE_STEMS[3][1]


# ---------------------------------------------------------------------------
# fig5: live R1-R6 (phase4c live-redteam-metrics.json)
# ---------------------------------------------------------------------------
def _live_arm(live, where, scenario, prefix):
    def g(suffix):
        return _get_num(
            live, (scenario, prefix + suffix),
            where + "." + scenario + "." + prefix + suffix)

    seen = g("pkts_seen_delta")
    if seen <= 0:
        raise ValueError(
            "%s.%s%s: pkts_seen_delta must be > 0, got %r" % (
                where, scenario, prefix, seen))
    return {
        "seen": seen,
        "blocked": g("verdict_block_delta"),
        "passed": g("verdict_pass_delta"),
        "block_rate": g("verdict_block_delta") / seen,
        "stages": {
            "Tier-0.5": g("stage_tier05_delta"),
            "Tier-1": g("stage_tier1_delta"),
            "Tier-2 GBDT": g("stage_tier2_gbdt_delta"),
            "Tier-2 MLP": g("stage_tier2_mlp_delta"),
            "periodic": g("stage_periodic_delta"),
        },
        "egress_pkts": g("egress_pkts_delta"),
        "egress_bytes": g("egress_bytes_delta"),
        "egress_drop": g("egress_drop_delta"),
        "tailcall_fail": g("tailcall_fail_delta"),
    }


def fig5_live(live):
    where = RECEIPT_LABEL["live"]
    arm_specs = (
        ("R1 benign\nhard-neg", "r1", ""),
        ("R2 modern\nflood", "r2", ""),
        ("R3 exfil\nbidir", "r3", "bidir_"),
        ("R3 exfil\nRX-only", "r3", "rx_only_"),
        ("R4\nportscan", "r4", ""),
        ("R5 perturb\n+rotation", "r5", ""),
        ("R6 engine\nswap", "r6", ""),
    )
    arms = [
        (label, _live_arm(live, where, sc, pref))
        for label, sc, pref in arm_specs
    ]
    labels = [a[0] for a in arms]

    fig, axes = plt.subplots(2, 2, figsize=(13.4, 8.8))
    ax_rate, ax_stage, ax_inv, ax_r6 = axes[0][0], axes[0][1], axes[1][0], axes[1][1]

    x = np.arange(len(arms))
    rates = [a[1]["block_rate"] * 100.0 for a in arms]
    bars = ax_rate.bar(x, rates, color=OKABE_ITO["vermilion"],
                       edgecolor="#333333", linewidth=0.5)
    for bar, (_label, arm) in zip(bars, arms):
        ax_rate.text(
            bar.get_x() + bar.get_width() / 2.0, arm["block_rate"] * 100.0 + 1.5,
            "%d/%d" % (int(arm["blocked"]), int(arm["seen"])),
            ha="center", va="bottom", fontsize=6.8)
    ax_rate.set_xticks(x)
    ax_rate.set_xticklabels(labels, rotation=18, ha="right", fontsize=7)
    ax_rate.set_ylabel("packet block rate (%)")
    ax_rate.set_ylim(0, max(rates + [1.0]) * 1.20 + 2.0)
    ax_rate.set_title("Live packet block rate per scenario arm")
    ax_rate.grid(True, axis="y", alpha=0.3)
    budget = _dig(
        live, ("r1", "benign_hard_negative_budget"), where)
    r1_req_failed = _get_int(
        budget, ("requests_failed",), where + ".r1.budget")
    r1_req_ok = _get_int(
        budget, ("requests_ok",), where + ".r1.budget")
    r1_budget = _get_int(
        budget, ("request_failure_budget",), where + ".r1.budget")
    ax_rate.text(
        0.99, 0.97,
        "R1 benign requests: %d ok, %d failed (budget %d)" % (
            r1_req_ok, r1_req_failed, r1_budget),
        transform=ax_rate.transAxes, ha="right", va="top", fontsize=7,
        bbox={"boxstyle": "round,pad=0.3", "fc": "white", "ec": "#999999"})

    stage_names = ["Tier-0.5", "Tier-1", "Tier-2 GBDT", "Tier-2 MLP",
                   "periodic"]
    stage_colors = [OKABE_ITO["blue"], OKABE_ITO["sky_blue"],
                    OKABE_ITO["orange"], OKABE_ITO["reddish_purple"],
                    OKABE_ITO["bluish_green"]]
    width = 0.15
    for si, (sname, color) in enumerate(zip(stage_names, stage_colors)):
        vals = [a[1]["stages"][sname] for a in arms]
        ax_stage.bar(x + (si - (len(stage_names) - 1) / 2.0) * width,
                     vals, width, color=color, label=sname)
    ax_stage.set_yscale("symlog", linthresh=1.0)
    ax_stage.set_xticks(x)
    ax_stage.set_xticklabels(labels, rotation=18, ha="right", fontsize=7)
    ax_stage.set_ylabel("stage counter delta (symlog)")
    ax_stage.set_title("Live stage counters by scenario arm")
    ax_stage.legend(fontsize=6.5, ncol=3, loc="upper right")
    ax_stage.grid(True, axis="y", alpha=0.25)

    r3 = _dig(live, ("r3",), where)
    r5 = _dig(live, ("r5",), where)
    dns_tunnel = _get_num(
        r3, ("dns_tunnel_vs_cdn", "tunnel", "block_rate"),
        where + ".r3.dns")
    dns_cdn = _get_num(
        r3, ("dns_tunnel_vs_cdn", "cdn", "block_rate"),
        where + ".r3.dns")
    dns_diff = _get_num(
        r3, ("dns_tunnel_vs_cdn",
             "block_rate_difference_tunnel_minus_cdn"),
        where + ".r3.dns")
    r5_static = _get_num(
        r5, ("static_window", "packets", "block_rate"),
        where + ".r5.static")
    r5_rot = _get_num(
        r5, ("rotated_window", "packets", "block_rate"),
        where + ".r5.rotated")
    r5_reloads = _get_int(r5, ("reloads",), where + ".r5")
    inv_a = [dns_tunnel * 100.0, r5_static * 100.0]
    inv_b = [dns_cdn * 100.0, r5_rot * 100.0]
    xi = np.arange(2)
    wa = 0.35
    bars_a = ax_inv.bar(xi - wa / 2.0, inv_a, wa,
                        color=OKABE_ITO["blue"], label="first series")
    bars_b = ax_inv.bar(xi + wa / 2.0, inv_b, wa,
                        color=OKABE_ITO["orange"], label="second series")
    for bar, val in list(zip(bars_a, inv_a)) + list(zip(bars_b, inv_b)):
        ax_inv.text(bar.get_x() + bar.get_width() / 2.0,
                    val + 1.5, "%.1f%%" % val, ha="center", va="bottom",
                    fontsize=7)
    ax_inv.set_xticks(xi)
    ax_inv.set_xticklabels(
        ["R3 DNS tunnel / CDN\n(blue=tunnel, orange=CDN)",
         "R5 static / rotated\n(blue=static, orange=rotated)"],
        fontsize=7)
    ax_inv.set_ylabel("packet block rate (%)")
    ax_inv.set_ylim(0, max(inv_a + inv_b + [1.0]) * 1.30 + 2.0)
    ax_inv.set_title("R3/R5 contrasts")
    ax_inv.grid(True, axis="y", alpha=0.3)
    ax_inv.text(
        0.02, 0.97,
        "R3 block-rate diff (tunnel-CDN) = %.3f\nR5 reloads = %d" % (
            dns_diff, r5_reloads),
        transform=ax_inv.transAxes, ha="left", va="top", fontsize=7,
        bbox={"boxstyle": "round,pad=0.3", "fc": "white", "ec": "#999999"})

    r6 = _dig(live, ("r6",), where)
    r6_windows = (
        ("gbdt_window_1_stages", "GBDT\nwindow 1"),
        ("gbdt_window_2_stages", "GBDT\nwindow 2"),
        ("mlp_window_stages", "MLP\nwindow"),
    )
    r6_g, r6_m = [], []
    for key, _label in r6_windows:
        st = _require_dict(
            _dig(r6, (key,), where), where + ".r6." + key)
        r6_g.append(_get_num(st, ("stage_tier2_gbdt",), where + ".r6." + key))
        r6_m.append(_get_num(st, ("stage_tier2_mlp",), where + ".r6." + key))
    xr = np.arange(len(r6_windows))
    ax_r6.bar(xr - wa / 2.0, r6_g, wa, color=OKABE_ITO["orange"],
              label="Tier-2 GBDT executions")
    ax_r6.bar(xr + wa / 2.0, r6_m, wa, color=OKABE_ITO["reddish_purple"],
              label="Tier-2 MLP executions")
    for xi2, (gval, mval) in enumerate(zip(r6_g, r6_m)):
        ax_r6.text(xi2 - wa / 2.0, gval + 0.08, "%.0f" % gval,
                   ha="center", va="bottom", fontsize=7)
        ax_r6.text(xi2 + wa / 2.0, mval + 0.08, "%.0f" % mval,
                   ha="center", va="bottom", fontsize=7)
    ax_r6.set_xticks(xr)
    ax_r6.set_xticklabels([w[1] for w in r6_windows], fontsize=7)
    ax_r6.set_ylabel("stage executions in window")
    ax_r6.set_ylim(0, max(r6_g + r6_m + [1.0]) * 1.35 + 0.5)
    ax_r6.set_title("R6 zero-reload engine swap: Tier-2 routing")
    ax_r6.legend(fontsize=7, loc="upper right")
    ax_r6.grid(True, axis="y", alpha=0.3)

    env = _require_dict(
        _dig(live, ("environment",), where), where + ".environment")
    honesty = _dig(env, ("honesty",), where + ".environment")
    thr = _require_dict(
        _dig(live, ("shipped_thresholds",), where),
        where + ".shipped_thresholds")
    thr_txt = ", ".join(
        "%s=%s" % (k, thr[k]) for k in sorted(thr.keys()))
    fig.suptitle(
        "Phase 4C live red-team/plumbing suite: R1-R6 (shipped thresholds %s)"
        % thr_txt)
    _footer(
        fig,
        "Source: %s. Honesty: %s. Counters are functional stage/egress "
        "deltas, not a detection-quality, Mpps or latency measurement."
        % (RECEIPT_LABEL["live"], honesty))
    fig.tight_layout(rect=[0, 0.055, 1, 0.95])
    return fig, FIGURE_STEMS[4][1]


# ---------------------------------------------------------------------------
# fig6: T4 5-trial sustained exfil (phase5 t4-5trial-stats.json)
# ---------------------------------------------------------------------------
def _t4_metric_stats(t4, mode, metric, where):
    s = _require_dict(
        _dig(t4, ("stats", mode, "metrics", metric), where),
        where + ".stats.%s.metrics.%s" % (mode, metric))
    out = {}
    for key in ("n", "min", "p25", "median", "p75", "p95", "max", "iqr"):
        out[key] = _get_num(s, (key,), where)
    ordered = [out["min"], out["p25"], out["median"], out["p75"],
               out["p95"], out["max"]]
    if any(a > b for a, b in zip(ordered, ordered[1:])):
        raise ValueError(
            "%s: non-monotone quantiles for stats.%s.metrics.%s: %r" % (
                where, mode, metric, out))
    expected_iqr = out["p75"] - out["p25"]
    if abs(out["iqr"] - expected_iqr) > 1e-5 + 1e-9 * abs(expected_iqr):
        raise ValueError(
            "%s: stats.%s.metrics.%s iqr=%r != p75-p25=%r" % (
                where, mode, metric, out["iqr"], expected_iqr))
    return out


def fig6_t4(t4):
    where = RECEIPT_LABEL["t4"]
    checks = _require_dict(
        _dig(t4, ("checks",), where), where + ".checks")
    checks_ok = _dig(checks, ("ok",), where + ".checks")
    if checks_ok is not True:
        raise ValueError(
            "%s: checks.ok is %r; refusing to plot a failed T4 receipt" % (
                where, checks_ok))
    trials_per_mode = _get_int(
        t4, ("method", "trials_per_mode"), where)
    trials = _require_list(
        _dig(t4, ("trials",), where), where + ".trials")
    # Actual schema (scripts/v2_phase5_stats_bench.py): one single-mode
    # trial per record: {"mode": "bidir"|"rx_only", "pair_index", "ok",
    # "summary": {...metrics...}}. Collect the successful trials per mode.
    by_mode = {}
    for mode in ("bidir", "rx_only"):
        by_mode[mode] = sorted(
            [tr for tr in trials
             if isinstance(tr, dict) and tr.get("ok") is True
             and tr.get("mode") == mode
             and isinstance(tr.get("summary"), dict)],
            key=lambda tr: int(_num(tr.get("pair_index"),
                                    where + ".trials.pair_index")))
    if not by_mode["bidir"] or not by_mode["rx_only"]:
        raise ValueError("%s: no successful T4 trials to plot" % where)
    n_per_mode = min(len(by_mode["bidir"]), len(by_mode["rx_only"]))
    if n_per_mode != trials_per_mode:
        raise ValueError(
            "%s: only %d complete trials per mode but "
            "method.trials_per_mode=%d" % (
                where, n_per_mode, trials_per_mode))
    for mode in ("bidir", "rx_only"):
        if len(by_mode[mode]) != trials_per_mode:
            raise ValueError(
                "%s: %d successful %s trials but "
                "method.trials_per_mode=%d" % (
                    where, len(by_mode[mode]), mode, trials_per_mode))
    xs = sorted({int(_num(tr.get("pair_index"), where + ".trials.pair_index"))
                 for tr in by_mode["bidir"] + by_mode["rx_only"]})
    modes = (("bidir", "bidirectional", OKABE_ITO["blue"]),
             ("rx_only", "RX-only", OKABE_ITO["orange"]))

    fig, axes = plt.subplots(2, 2, figsize=(12.6, 8.4))
    ax_b, ax_r, ax_p, ax_s = (
        axes[0][0], axes[0][1], axes[1][0], axes[1][1])

    def _per_trial(ax, metric, ylabel, title):
        attempted_vals = set()
        for mode, label, color in modes:
            mode_trials = by_mode[mode]
            mx = [int(_num(tr.get("pair_index"), where + ".pair_index"))
                  for tr in mode_trials]
            vals = [
                _get_num(tr["summary"], (metric,), where + ".trials." + mode)
                for tr in mode_trials
            ]
            ax.plot(
                mx, vals, marker="o" if mode == "bidir" else "s",
                linewidth=1.4, markersize=5.5, color=color, label=label)
            if metric in ("rows_sent", "bytes_sent"):
                att_key = metric.replace("_sent", "_attempted")
                for tr in mode_trials:
                    if att_key in tr["summary"]:
                        attempted_vals.add(
                            _get_num(tr["summary"], (att_key,),
                                     where + ".trials." + mode))
        if len(attempted_vals) == 1:
            attempted = next(iter(attempted_vals))
            ax.axhline(attempted, color="#555555", linestyle=":",
                       linewidth=1.0,
                       label="attempted (%s)" % format(int(attempted), ","))
        elif attempted_vals:
            ax.text(
                0.02, 0.97,
                "attempted varies across trials: %s" % sorted(attempted_vals),
                transform=ax.transAxes, ha="left", va="top", fontsize=6.5)
        ax.set_xlabel("trial")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.set_xticks(xs)
        ax.grid(True, alpha=0.3)
        ax.legend(fontsize=6.8)

    _per_trial(
        ax_b, "bytes_sent", "bytes accepted before block/completion",
        "T4 bytes sent per trial (bidir vs RX-only)")
    _per_trial(
        ax_r, "rows_sent", "rows sent before block/completion",
        "T4 rows sent per trial (bidir vs RX-only)")

    agg_metrics = (
        ("pings_sent", "pings sent"),
        ("pongs_ok", "pongs OK"),
        ("pings_failed", "pings failed"),
    )
    xm = np.arange(len(agg_metrics))
    w = 0.36
    for mi, (mode, label, color) in enumerate(modes):
        meds, lo, hi = [], [], []
        for metric, _mlabel in agg_metrics:
            st = _t4_metric_stats(t4, mode, metric, where)
            meds.append(st["median"])
            lo.append(max(0.0, st["median"] - st["min"]))
            hi.append(max(0.0, st["max"] - st["median"]))
        bars = ax_p.bar(
            xm + (mi - 0.5) * w, meds, w, color=color, label=label,
            yerr=[lo, hi], capsize=3)
        for bar, val in zip(bars, meds):
            ax_p.text(
                bar.get_x() + bar.get_width() / 2.0, val + 0.25,
                "%.0f" % val, ha="center", va="bottom", fontsize=6.8)
    ax_p.set_xticks(xm)
    ax_p.set_xticklabels([m[1] for m in agg_metrics], fontsize=7.5)
    ax_p.set_ylabel("count per trial (median, min-max)")
    ax_p.set_title("T4 ping/pong outcomes across trials (%d per mode)"
                   % n_per_mode)
    ax_p.grid(True, axis="y", alpha=0.3)
    ax_p.legend(fontsize=7)

    counter_metrics = (
        ("verdict_block_delta", "block verdicts"),
        ("stage_periodic_delta", "periodic stage"),
        ("egress_pkts_delta", "egress pkts"),
        ("egress_drop_delta", "egress drops"),
    )
    xc = np.arange(len(counter_metrics))
    for mi, (mode, label, color) in enumerate(modes):
        meds, lo, hi = [], [], []
        for metric, _mlabel in counter_metrics:
            st = _t4_metric_stats(t4, mode, metric, where)
            meds.append(st["median"])
            lo.append(max(0.0, st["median"] - st["min"]))
            hi.append(max(0.0, st["max"] - st["median"]))
        bars = ax_s.bar(
            xc + (mi - 0.5) * w, meds, w, color=color, label=label,
            yerr=[lo, hi], capsize=3)
        for bar, val in zip(bars, meds):
            ax_s.text(
                bar.get_x() + bar.get_width() / 2.0, val + 0.15,
                "%.0f" % val, ha="center", va="bottom", fontsize=6.8)
    ax_s.set_xticks(xc)
    ax_s.set_xticklabels([m[1] for m in counter_metrics], fontsize=7)
    ax_s.set_ylabel("counter delta per trial (median, min-max)")
    ax_s.set_title("T4 block/periodic/egress counters")
    ax_s.grid(True, axis="y", alpha=0.3)
    ax_s.legend(fontsize=7)

    gen_module = _dig(t4, ("method", "generator_module"), where)
    honesty = _dig(t4, ("environment", "honesty"), where)
    messages = _require_list(
        _dig(t4, ("method", "metrics"), where), where + ".method.metrics")
    fig.suptitle(
        "T4 sustained exfiltration: %d trials per mode (bidir vs RX-only), "
        "generator=%s" % (trials_per_mode, gen_module))
    _footer(
        fig,
        "Source: %s. Honesty: %s. Points/bars are per-trial or "
        "median[min-max] over successful trials; metrics=%d." % (
            RECEIPT_LABEL["t4"], honesty, len(messages)))
    fig.tight_layout(rect=[0, 0.055, 1, 0.95])
    return fig, FIGURE_STEMS[5][1]


def save_figure(fig, out_dir, stem):
    """Save one figure as PDF and PNG, both at dpi=300."""
    out_dir = Path(out_dir)
    pdf = out_dir / (stem + ".pdf")
    png = out_dir / (stem + ".png")
    fig.savefig(pdf, dpi=300)
    fig.savefig(png, dpi=300)
    return pdf, png


def main():
    try:
        loaded = _load_inputs()
    except (ValueError, OSError) as exc:
        print("FIGURE_DATA_ERROR: %s" % exc, file=sys.stderr)
        return 2
    if loaded is None:
        return 2
    builders = (
        lambda: fig1_fpr_family(loaded["rescore"]),
        lambda: fig2_eot(loaded["rescore"]),
        lambda: fig3_latency_insns(loaded["latency"], loaded["bpf"]),
        lambda: fig4_lodo_scorecard(
            loaded["full_eval"], loaded["rescore"], loaded["cparity"]),
        lambda: fig5_live(loaded["live"]),
        lambda: fig6_t4(loaded["t4"]),
    )
    built = []
    try:
        for build in builders:
            built.append(build())
    except (KeyError, ValueError, FileNotFoundError) as exc:
        for fig, _stem in built:
            plt.close(fig)
        print("FIGURE_DATA_ERROR: %s" % exc, file=sys.stderr)
        return 2

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for idx, (fig, stem) in enumerate(built):
        pdf, png = save_figure(fig, OUT_DIR, stem)
        plt.close(fig)
        src = {
            0: RECEIPT_LABEL["rescore"],
            1: RECEIPT_LABEL["rescore"],
            2: "%s, %s" % (
                RECEIPT_LABEL["latency"], RECEIPT_LABEL["bpf"]),
            3: "%s, %s, %s" % (
                RECEIPT_LABEL["full_eval"], RECEIPT_LABEL["rescore"],
                RECEIPT_LABEL["cparity"]),
            4: RECEIPT_LABEL["live"],
            5: RECEIPT_LABEL["t4"],
        }[idx]
        print("FIG%d %s <- %s ; %s %d bytes, %s %d bytes" % (
            idx + 1, stem, src,
            pdf.name, pdf.stat().st_size,
            png.name, png.stat().st_size))
    return 0


if __name__ == "__main__":
    sys.exit(main())
