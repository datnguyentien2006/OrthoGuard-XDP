"""OrthoGuard-XDP Phase 6 paper figures (generate_figures.py).

Run (from the repository root, with the project venv python):

    <venv-python> paper/generate_figures.py

Outputs: paper/figures/fig{1..6}_*.{pdf,png} (PNG at dpi=300).  The caller
(primary agent) saves stdout to docs/receipts/phase6-figures-manifest.txt;
this script itself writes only the figure files and prints one provenance
line per figure ("FIGx <- receipt files read").

Anti-paperware discipline: every plotted number is loaded dynamically from
docs/receipts/*.json at runtime.  The only literals in this file are axis /
label constants and the FIG1 architecture-diagram labels.  No metric value
(F1, ASR, latency, offload, ...) is hardcoded; if a required receipt or key
is missing the script raises FileNotFoundError / KeyError listing the
expected paths (the primary agent runs Phase 6 RQ4 before figures).

Expected receipt schemas
------------------------
Phase 6 RQ4 (docs/receipts/phase6-rq4-eval.json; may be written by a parallel
worker -- lookup is therefore coded defensively with alternate spellings):

    bench: {noop, vanilla, advtrain, og_fast, og_slow:
              {kernel_median_ns, kernel_iqr_ns, ...}}
    effective_latency: {<regime>: {effective_median_ns, effective_iqr_ns?,
                                   offload?}}   # a "clean"/"live_clean" regime
                                                 # is preferred for FIG2(a).
        If no direct effective value is present, the cascaded effective
        latency is computed as offload*L_fast + (1-offload)*L_slow, with
        L_fast / L_slow from bench.og_fast / bench.og_slow and the offload
        read from RQ4 fields (offload.live_clean,
        regimes.live_clean.offload_fraction, ...).  As a last resort the
        live-clean offload is read from phase5b-rq3 wave0.eval.clean.offload.
    cpu_isolation: {idle, pinned, unpinned:
                     {p95_ms, req_per_s, affinity}}

Existing receipts (key paths verified against the files on disk):

    phase5b-rq3-eval.json
        wave0.eval.clean.offload, wave0.eval.chaos_gilbert.offload
        exp5a.wave1_enforcing.{rudy_B,slowread_X,feedback_tls}.detection_latched
        exp5a.wave1_enforcing.rudy_B.probe_success
        exp5a.wave2.{exact_rudy,exact_slowread,exact_feedback,
                     near_variant_feedback,historical_slowheaders}
            .detection_latched (+ .probe_success for exact_rudy)
        exp5a.adaptation.{telemetry_ms_total,retrain_ms,canary_ms,
                           shadow_write_ms,atomic_flip_us}
        exp5b.poison_sweep.{config.fractions, table.<frac>.<mode>.
            {wave10_golden_normal_fpr, accepts, rollbacks},
            breaking_point_guarded_fraction, breaking_point_unguarded_fraction}
        exp5b.eta_sweep.{config.etas, table.<eta>.<mode>.
            {wave10_golden_normal_fpr, accepts, rollbacks},
            breaking_point_guarded_eta, breaking_point_unguarded_eta}
        exp5c.comparison.{baseline_no_swaps,with_swaps}.
            {completion_rate, p95_ms, keepalive_survived,
             keepalive_connected, swaps}
    phase5b-pcap-track.json
        metrics.{vanilla,advtrain,og_unidir}.flow_grouped.
            {precision, recall, f1, mcc}
        metrics.og_unidir.offload.offload   (fraction; vanilla/advtrain have
            no offload field in this receipt -> plotted as n/a, not zero)
    phase4b-rq2-eval.json
        exp4b3.{vanilla,advtrain,og_bidir}.dump_detection_rate
        exp4b3.{...}.stats_delta.flow_creates
    phase4.5a-verify.json
        test2_cms_rotation.run_a.stats_delta.admission_syn_filtered
            (no rotation)
        test2_cms_rotation.run_b.stats_delta.admission_syn_filtered
            (rotating)

Figures
-------
FIG1 architecture diagram (no data).
FIG2 kernel latency + cascaded effective latency + offload regimes.
FIG3 real-PCAP detection/offload + compound attack + rotating CMS.
FIG4 Wave1-vs-Wave2 detection + adaptation latency breakdown.
FIG5 poison sweep + label-noise (eta) sweep.
FIG6 hot-swap continuity (Exp5C) + CPU isolation (RQ4).
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

plt.rcParams.update(
    {
        "font.family": "serif",
        "font.serif": ["DejaVu Serif"],
        "font.size": 9,
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "legend.fontsize": 8,
        "figure.titlesize": 11,
    }
)

REPO = Path(__file__).resolve().parents[1]
RECEIPTS = REPO / "docs" / "receipts"
OUT = REPO / "paper" / "figures"

# Okabe-Ito colourblind-safe palette (Tol/Wong 2011).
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

_MISSING = object()
_RAISE = object()

RQ4_NAME = "phase6-rq4-eval.json"
RQ3_NAME = "phase5b-rq3-eval.json"
PCAP_NAME = "phase5b-pcap-track.json"
RQ2_NAME = "phase4b-rq2-eval.json"
V45_NAME = "phase4.5a-verify.json"


# --------------------------------------------------------------------------
# Tolerant receipt access helpers
# --------------------------------------------------------------------------
def _norm(key):
    return str(key).strip().lower().replace("-", "_").replace(" ", "_")


def _lookup(data, dotted):
    """Walk a dotted path; segments match exactly or case/sep-insensitively.

    Numeric segments index into lists.  Returns _MISSING when not found.
    """
    cur = data
    for seg in str(dotted).split("."):
        if isinstance(cur, list):
            try:
                idx = int(seg)
            except ValueError:
                return _MISSING
            if idx < 0 or idx >= len(cur):
                return _MISSING
            cur = cur[idx]
            continue
        if not isinstance(cur, dict):
            return _MISSING
        if seg in cur:
            cur = cur[seg]
            continue
        nseg = _norm(seg)
        found = _MISSING
        for key in cur:
            if _norm(key) == nseg:
                found = cur[key]
                break
        if found is _MISSING:
            return _MISSING
        cur = found
    return cur


def _get(data, *paths, default=_RAISE, where="receipt"):
    """Return the first dotted path found, else raise/default.

    On failure the KeyError lists every expected path that was tried.
    """
    for path in paths:
        value = _lookup(data, path)
        if value is not _MISSING:
            return value
    if default is not _RAISE:
        return default
    if isinstance(data, dict):
        avail = ", ".join(sorted(str(k) for k in data.keys()))
    else:
        avail = type(data).__name__
    raise KeyError(
        "%s: none of the expected key paths were found: %s; "
        "available keys at this level: [%s]"
        % (where, ", ".join(paths), avail)
    )


def _find_path(data, *substrs):
    """Depth-first search for a key containing all substrings (normalised).

    Returns (dotted_path, value) or (None, _MISSING).
    """
    subs = tuple(_norm(s) for s in substrs)

    def walk(node, path):
        if isinstance(node, dict):
            for key, val in node.items():
                here = "%s.%s" % (path, key) if path else str(key)
                if all(s in _norm(key) for s in subs):
                    return (here, val)
                hit = walk(val, here)
                if hit[0] is not None:
                    return hit
        elif isinstance(node, list):
            for idx, val in enumerate(node):
                hit = walk(val, "%s[%d]" % (path, idx))
                if hit[0] is not None:
                    return hit
        return (None, _MISSING)

    return walk(data, "")


def _find(data, *substrs, default=_RAISE, where="receipt"):
    _, value = _find_path(data, *substrs)
    if value is not _MISSING:
        return value
    if default is not _RAISE:
        return default
    raise KeyError(
        "%s: no key containing %s found" % (where, " + ".join(substrs))
    )


def _num(value, where):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise KeyError("%s: expected a number, got %r" % (where, value))
    return float(value)


def _num_field(data, paths, find_subs, where):
    """Numeric field via explicit paths first, then a bounded substring find."""
    value = _get(data, *paths, default=_MISSING, where=where)
    if value is _MISSING and find_subs:
        value = _find(data, *find_subs, default=_MISSING, where=where)
    if value is _MISSING:
        raise KeyError(
            "%s: none of the expected fields were found: %s"
            % (where, ", ".join(paths))
        )
    return _num(value, where)


def _opt_fraction(value, where):
    frac = _num(value, where)
    if 0.0 <= frac <= 1.0:
        return frac
    if 1.0 < frac <= 100.0:
        return frac / 100.0
    raise KeyError("%s: offload fraction out of range: %r" % (where, value))


def _load_receipt(name):
    path = RECEIPTS / name
    if not path.is_file():
        raise FileNotFoundError(
            "Required receipt missing: %s -- run the owning experiment "
            "first (the primary agent runs Phase 6 RQ4 before figures)"
            % path
        )
    return json.loads(path.read_text(encoding="utf-8"))


def _save(fig, stem):
    OUT.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(OUT / ("%s.pdf" % stem))
    fig.savefig(OUT / ("%s.png" % stem), dpi=300)
    plt.close(fig)


def _grid_y(ax):
    ax.grid(True, axis="y", alpha=0.3)
    ax.set_axisbelow(True)


def _bar_labels(ax, containers, fmt="{:.2f}"):
    for container in containers:
        for patch in container:
            height = patch.get_height()
            if height is None or (isinstance(height, float) and math.isnan(height)):
                continue
            ax.annotate(
                fmt.format(height),
                (patch.get_x() + patch.get_width() / 2.0, height),
                textcoords="offset points",
                xytext=(0, 2),
                ha="center",
                va="bottom",
                fontsize=7.5,
            )


def _fmt_ns(value):
    return "%.0f" % value if abs(value) >= 10 else "%.1f" % value


# --------------------------------------------------------------------------
# FIG1 -- architecture diagram (no plotted data)
# --------------------------------------------------------------------------
def _box(ax, x, y, w, h, label, fc, ec="#000000", fontsize=8, alpha=1.0):
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.04,rounding_size=0.08",
        facecolor=fc,
        edgecolor=ec,
        linewidth=1.0,
        alpha=alpha,
    )
    ax.add_patch(patch)
    ax.text(
        x + w / 2.0,
        y + h / 2.0,
        label,
        ha="center",
        va="center",
        fontsize=fontsize,
        linespacing=1.25,
    )
    return patch


def _arrow(ax, src, dst, rad=0.0):
    ax.add_patch(
        FancyArrowPatch(
            src,
            dst,
            arrowstyle="-|>",
            mutation_scale=11,
            linewidth=1.1,
            color="#000000",
            connectionstyle="arc3,rad=%s" % rad,
            shrinkA=1,
            shrinkB=1,
        )
    )


def fig1_architecture():
    fig, ax = plt.subplots(figsize=(10.0, 5.2))
    ax.set_xlim(0.0, 10.0)
    ax.set_ylim(0.0, 5.4)
    ax.axis("off")

    # Attacker (left) and victim (right); centres aligned with the Tier1 row.
    _box(
        ax, 0.25, 3.16, 1.75, 1.05,
        "Attacker\nog_att / tcpreplay",
        OKABE_ITO["orange"], fontsize=8.5,
    )
    _box(
        ax, 7.45, 3.16, 1.95, 1.05,
        "Victim\nog_vic\nnginx / C2",
        OKABE_ITO["reddish_purple"], fontsize=8.5,
    )

    # og_mid container on veth_wan (translucent fill, then outline).
    ax.add_patch(
        FancyBboxPatch(
            (2.35, 2.15), 4.75, 2.35,
            boxstyle="round,pad=0.04,rounding_size=0.10",
            facecolor="none",
            edgecolor=OKABE_ITO["blue"],
            linewidth=1.4,
        )
    )
    ax.text(
        4.72, 4.28, "og_mid (veth_wan ingress)",
        ha="center", va="center", fontsize=9, weight="bold",
        color=OKABE_ITO["blue"],
    )

    _box(ax, 2.55, 3.35, 1.30, 0.68, "IPv4 ihl/Frag\nGuard",
         OKABE_ITO["sky_blue"], fontsize=7.5)
    _box(ax, 4.02, 3.35, 1.25, 0.68, "Rotating\n2-Bank CMS",
         OKABE_ITO["sky_blue"], fontsize=7.5)
    _box(ax, 5.44, 3.35, 1.45, 0.68, "Tier1 Fast-Path\n(0..14)",
         OKABE_ITO["bluish_green"], fontsize=7.5)
    _box(ax, 2.55, 2.38, 1.30, 0.68, "bpf_tail_call",
         OKABE_ITO["yellow"], fontsize=7.5)
    _box(ax, 4.02, 2.38, 2.87, 0.68,
         "Tier2: 3 Experts + lan_reply_map\n(from veth_lan) + Flow-Sticky MTD",
         OKABE_ITO["bluish_green"], fontsize=7.5)

    _arrow(ax, (2.00, 3.69), (2.53, 3.69))          # attacker -> guard
    _arrow(ax, (3.85, 3.69), (4.00, 3.69))          # guard -> CMS
    _arrow(ax, (5.27, 3.69), (5.42, 3.69))          # CMS -> Tier1
    _arrow(ax, (6.16, 3.35), (3.25, 3.08), rad=0.22)  # Tier1 -> tail call
    ax.text(4.72, 3.20, "escalate (tail call)", ha="center", va="center",
            fontsize=7, style="italic")
    _arrow(ax, (3.85, 2.72), (4.00, 2.72))          # tail call -> Tier2
    _arrow(ax, (6.89, 2.72), (7.43, 3.30), rad=0.18)  # Tier2 -> victim

    # Telemetry + control loop below.
    _box(ax, 2.55, 1.05, 1.75, 0.72, "suspect_ringbuf",
         OKABE_ITO["sky_blue"], fontsize=8)
    _arrow(ax, (3.42, 2.15), (3.42, 1.79))
    _box(ax, 4.75, 0.82, 2.95, 1.18,
         "Control Plane (cores 12-15)\nZero-DPI Telemetry +\nGating + Canary",
         OKABE_ITO["orange"], fontsize=8)
    _arrow(ax, (4.30, 1.41), (4.73, 1.41))
    _arrow(ax, (7.70, 1.45), (7.12, 2.95), rad=-0.25)
    ax.text(8.55, 2.20, "Paced shadow-bank\nhot-swap (atomic flip)",
            ha="center", va="center", fontsize=7.5, style="italic")

    _save(fig, "fig1_architecture")
    return []


# --------------------------------------------------------------------------
# FIG2 -- kernel latency, cascaded effective latency, offload regimes
# --------------------------------------------------------------------------
_BENCH_MODELS = [
    ("noop", ["noop", "no_op", "nop", "null"]),
    ("vanilla", ["vanilla"]),
    ("advtrain", ["advtrain", "adv_train", "adversarial_train"]),
    ("og_fast", ["og_fast", "og_tier1", "tier1_fast", "fast_path"]),
    ("og_slow", ["og_slow", "og_tier2", "tier2_slow", "slow_path"]),
]
_MEDIAN_PATHS = (
    "kernel_median_ns", "median_ns", "kernel_median",
    "median_kernel_ns", "median",
)
_IQR_PATHS = ("kernel_iqr_ns", "iqr_ns", "kernel_iqr", "iqr")


def _rq4_bench(rq4):
    container = _get(
        rq4,
        "bench", "benchmarks", "kernel_bench", "microbench",
        "microbenchmarks", "bench.kernel_bench",
        where="%s:bench container" % RQ4_NAME,
    )
    bench = {}
    for model, aliases in _BENCH_MODELS:
        entry = _MISSING
        for alias in aliases:
            entry = _lookup(container, alias)
            if entry is not _MISSING:
                break
        if entry is _MISSING:
            raise KeyError(
                "%s: bench entry for model %r not found (tried %s); "
                "available bench keys: [%s]"
                % (RQ4_NAME, model, ", ".join(aliases),
                   ", ".join(sorted(str(k) for k in container.keys()))
                   if isinstance(container, dict) else type(container).__name__)
            )
        median = _num_field(entry, _MEDIAN_PATHS, ("median",),
                            "%s bench.%s median" % (RQ4_NAME, model))
        iqr_value = _get(entry, *_IQR_PATHS)
        iqr = _num(iqr_value, "%s bench.%s iqr" % (RQ4_NAME, model))
        bench[model] = (median, iqr)
    return bench


def _rq4_effective(rq4, rq3, bench):
    """Direct effective latency if present, else offload-weighted compute."""
    eff_container = _get(
        rq4,
        "effective_latency", "effective_latencies", "cascaded_latency",
        "effective", "cascaded",
        default=_MISSING,
    )
    if isinstance(eff_container, dict):
        _regimes = eff_container.get("regimes")
        if isinstance(_regimes, dict):
            for _rk in ("live_clean", "clean"):
                _rv = _regimes.get(_rk)
                if isinstance(_rv, dict) and type(_rv.get("L_eff_ns")) in (int, float) and math.isfinite(float(_rv["L_eff_ns"])):
                    return float(_rv["L_eff_ns"]), 0.0
        regime = _MISSING
        regime_name = ""
        direct = _get(eff_container, *_MEDIAN_PATHS, default=_MISSING)
        alt_median = _get(
            eff_container,
            "effective_median_ns", "effective_ns", "effective_median",
            "cascaded_median_ns",
            default=_MISSING,
        )
        if direct is not _MISSING:
            regime = eff_container
        elif alt_median is not _MISSING:
            regime = eff_container
        else:
            for key in eff_container:
                if "clean" in _norm(key):
                    regime = eff_container[key]
                    regime_name = str(key)
                    break
            if regime is _MISSING:
                path, value = _find_path(eff_container, "clean")
                if value is not _MISSING:
                    regime, regime_name = value, path
        if isinstance(regime, (int, float)) and not isinstance(regime, bool):
            return float(regime), 0.0
        if isinstance(regime, dict):
            median = _num_field(
                regime,
                ("effective_median_ns", "effective_ns", "effective_median",
                 "cascaded_median_ns") + _MEDIAN_PATHS,
                ("effective", "median"),
                "%s effective_latency.%s" % (RQ4_NAME, regime_name or "<direct>"),
            )
            iqr_value = _get(
                regime,
                "effective_iqr_ns", "effective_iqr",
                *_IQR_PATHS,
            )
            return median, _num(iqr_value, "effective iqr")

    # Computed cascaded latency: offload*L_fast + (1-offload)*L_slow.
    l_fast = bench["og_fast"][0]
    l_slow = bench["og_slow"][0]
    offload = _get(
        rq4,
        "offload.live_clean", "offload_fraction.live_clean",
        "offloads.live_clean", "effective_offload.live_clean",
        "regimes.live_clean.offload_fraction", "regimes.live_clean.offload",
        default=_MISSING,
    )
    if offload is _MISSING:
        _, offload = _find_path(rq4, "live", "offload")
    if offload is _MISSING:
        offload = _get(
            rq3,
            "wave0.eval.clean.offload", "wave0_eval.clean.offload",
            where="%s live-clean offload fallback" % RQ3_NAME,
        )
    frac = _opt_fraction(offload, "live-clean offload")
    return frac * l_fast + (1.0 - frac) * l_slow, 0.0


def fig2_bench_offload(rq4, rq3, pcap):
    bench = _rq4_bench(rq4)
    eff_median, eff_iqr = _rq4_effective(rq4, rq3, bench)

    fig, axes = plt.subplots(
        1, 2, figsize=(10.0, 4.2),
        gridspec_kw={"width_ratios": [1.35, 1.0]},
    )
    ax = axes[0]
    labels = ["noop", "vanilla", "advtrain", "og_fast", "og_slow",
              "OG cascaded\neffective"]
    medians = [bench[m][0] for m, _ in _BENCH_MODELS] + [eff_median]
    iqrs = [bench[m][1] for m, _ in _BENCH_MODELS] + [eff_iqr]
    colors = [
        OKABE_ITO["black"], OKABE_ITO["sky_blue"], OKABE_ITO["vermilion"],
        OKABE_ITO["bluish_green"], OKABE_ITO["reddish_purple"],
        OKABE_ITO["orange"],
    ]
    x = np.arange(len(labels))
    # Error bars show median +/- IQR/2 (symmetric quartile approximation).
    bars = ax.bar(
        x, medians, yerr=[v / 2.0 for v in iqrs], capsize=3,
        color=colors, edgecolor="#000000", linewidth=0.5,
    )
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=25, ha="right")
    ax.set_ylabel("Kernel latency median (ns)")
    ax.set_title("(a) Kernel latency and cascaded effective latency", loc="left")
    top = max(m + iq / 2.0 for m, iq in zip(medians, iqrs))
    ax.set_ylim(0.0, top * 1.18 if top > 0 else 1.0)
    _grid_y(ax)
    for patch, value in zip(bars, medians):
        ax.annotate(
            _fmt_ns(value),
            (patch.get_x() + patch.get_width() / 2.0, value),
            textcoords="offset points", xytext=(0, 2),
            ha="center", va="bottom", fontsize=7.5,
        )
    ax.text(
        0.99, 0.96, "error bars: median +/- IQR/2",
        transform=ax.transAxes, ha="right", va="top", fontsize=7,
    )

    ax2 = axes[1]
    live_clean = _opt_fraction(
        _get(rq3, "wave0.eval.clean.offload", "wave0_eval.clean.offload",
             where="%s wave0 clean offload" % RQ3_NAME),
        "live-clean offload",
    )
    live_chaos = _opt_fraction(
        _get(rq3, "wave0.eval.chaos_gilbert.offload",
             "wave0_eval.chaos_gilbert.offload",
             where="%s wave0 chaos-gilbert offload" % RQ3_NAME),
        "live Gilbert-chaos offload",
    )
    real_pcap = _opt_fraction(
        _num_field(
            pcap,
            ("metrics.og_unidir.offload.offload",
             "metrics.og_unidir.offload_fraction", "metrics.og_unidir.offload"),
            ("offload",),
            "%s metrics.og_unidir offload" % PCAP_NAME,
        ),
        "real-PCAP offload",
    )
    offload_labels = ["Live Clean", "Live Gilbert\nChaos", "Real PCAP"]
    offload_values = [live_clean * 100.0, live_chaos * 100.0, real_pcap * 100.0]
    x2 = np.arange(len(offload_labels))
    bars2 = ax2.bar(
        x2, offload_values,
        color=[OKABE_ITO["blue"], OKABE_ITO["vermilion"],
               OKABE_ITO["bluish_green"]],
        edgecolor="#000000", linewidth=0.5,
    )
    ax2.set_xticks(x2)
    ax2.set_xticklabels(offload_labels)
    ax2.set_ylabel("Tier-1 offload (%)")
    ax2.set_title("(b) Tier-1 offload by regime", loc="left")
    ax2.set_ylim(0.0, max(offload_values) * 1.15 if offload_values else 100.0)
    _grid_y(ax2)
    _bar_labels(ax2, [bars2], fmt="{:.1f}%")

    _save(fig, "fig2_bench_offload")
    return [RQ4_NAME, RQ3_NAME, PCAP_NAME]


# --------------------------------------------------------------------------
# FIG3 -- real-PCAP detection, compound attack, rotating CMS
# --------------------------------------------------------------------------
def fig3_pcap_compound_cms(pcap, rq2, v45):
    fig = plt.figure(figsize=(10.0, 7.2))
    gs = fig.add_gridspec(
        2, 2, height_ratios=[1.15, 1.0], hspace=0.45, wspace=0.35,
    )
    ax_a = fig.add_subplot(gs[0, :])
    ax_b1 = fig.add_subplot(gs[1, 0])
    ax_b2 = fig.add_subplot(gs[1, 1])

    # (a) Flow-grouped PCAP metrics + offload (fraction, same 0-1 scale).
    models = [
        ("vanilla", "Vanilla", OKABE_ITO["sky_blue"]),
        ("advtrain", "AdvTrain", OKABE_ITO["vermilion"]),
        ("og_unidir", "OG-Unidir", OKABE_ITO["bluish_green"]),
    ]
    metric_specs = [
        ("precision", "Precision"), ("recall", "Recall"),
        ("f1", "F1"), ("mcc", "MCC"), ("offload", "Offload"),
    ]
    values = {}
    for metric, _label in metric_specs:
        row = []
        for model, _disp, _col in models:
            where = "%s metrics.%s %s" % (PCAP_NAME, model, metric)
            if metric == "offload":
                raw = _get(
                    pcap,
                    "metrics.%s.offload.offload" % model,
                    "metrics.%s.offload_fraction" % model,
                    default=_MISSING,
                )
                if raw is _MISSING:
                    holder = _lookup(pcap, "metrics.%s" % model)
                    raw = _find(holder, "offload", default=_MISSING) \
                        if isinstance(holder, dict) else _MISSING
                if raw is _MISSING or isinstance(raw, dict):
                    row.append(float("nan"))
                else:
                    row.append(_opt_fraction(raw, where))
            else:
                row.append(_num_field(
                    pcap,
                    ("metrics.%s.flow_grouped.%s" % (model, metric),
                     "metrics.%s.%s" % (model, metric)),
                    (),
                    where,
                ))
        values[metric] = row

    x = np.arange(len(metric_specs))
    width = 0.24
    for j, (_model, disp, colour) in enumerate(models):
        heights = [values[metric][j] for metric, _ in metric_specs]
        bars = ax_a.bar(
            x + (j - 1) * width, heights, width=width, label=disp,
            color=colour, edgecolor="#000000", linewidth=0.5,
        )
        _bar_labels(ax_a, [bars], fmt="{:.2f}")
        offload_bar = bars[-1]
        if math.isnan(heights[-1]):
            ax_a.annotate(
                "n/a",
                (offload_bar.get_x() + offload_bar.get_width() / 2.0, 0.0),
                textcoords="offset points", xytext=(0, 2),
                ha="center", va="bottom", fontsize=7.5,
            )
    ax_a.set_xticks(x)
    ax_a.set_xticklabels([label for _, label in metric_specs])
    ax_a.set_ylabel("Flow-grouped score (0-1; offload as fraction)")
    ax_a.set_title("(a) Real-PCAP flow-grouped detection and offload", loc="left")
    finite = [v for row in values.values() for v in row if not math.isnan(v)]
    lo = min(finite) if finite else 0.0
    ax_a.set_ylim(min(0.0, lo - 0.05), max(1.05, (max(finite) if finite else 1.0) * 1.12))
    _grid_y(ax_a)
    ax_a.legend(frameon=False, loc="best")

    # (b1) Compound attack Exp4B-3: dump detection + flow creates.
    defenses = [
        ("vanilla", "Vanilla", OKABE_ITO["sky_blue"]),
        ("advtrain", "AdvTrain", OKABE_ITO["vermilion"]),
        ("og_bidir", "OG-Bidir", OKABE_ITO["bluish_green"]),
    ]
    dump_values = []
    flow_values = []
    for defense, _disp, _col in defenses:
        where = "%s exp4b3.%s" % (RQ2_NAME, defense)
        dump_values.append(_num_field(
            rq2,
            ("exp4b3.%s.dump_detection_rate" % defense,
             "exp4b3.%s.dump_detection" % defense,
             "exp4b3.%s.detection_dump_rate" % defense),
            ("dump_detection",),
            where + " dump detection",
        ))
        holder = _lookup(rq2, "exp4b3.%s" % defense)
        flow_values.append(_num_field(
            holder if isinstance(holder, dict) else {},
            ("stats_delta.flow_creates", "flow_creates",
             "stats_delta.flow_creates_delta"),
            ("flow_creates",),
            where + " flow creates",
        ))
    xb = np.arange(len(defenses))
    bars_b1 = ax_b1.bar(
        xb, dump_values,
        color=[c for _, _, c in defenses],
        edgecolor="#000000", linewidth=0.5,
    )
    ax_b1.set_xticks(xb)
    ax_b1.set_xticklabels([d for _, d, _ in defenses])
    ax_b1.set_ylabel("Dump detection rate")
    ax_b1.set_title("(b1) Exp4B-3 compound attack", loc="left")
    ax_b1.set_ylim(0.0, max(dump_values) * 1.25 if dump_values else 1.0)
    _grid_y(ax_b1)
    _bar_labels(ax_b1, [bars_b1], fmt="{:.2f}")
    ax_b1r = ax_b1.twinx()
    ax_b1r.plot(
        xb, flow_values, color=OKABE_ITO["black"], marker="o",
        linewidth=1.2, markersize=4, label="Flow creates (delta)",
    )
    ax_b1r.set_ylabel("Flow creates (delta)")
    ax_b1r.ticklabel_format(axis="y", style="plain", useOffset=False)
    if flow_values:
        ax_b1r.set_ylim(0.0, max(flow_values) * 1.30)
        for xi, val in zip(xb, flow_values):
            ax_b1r.annotate(
                "%s" % format(int(round(val)), ","),
                (xi, val), textcoords="offset points", xytext=(0, 6),
                ha="center", va="bottom", fontsize=7.5,
            )

    # (b2) Rotating CMS Exp4.5A-2: SYN filtered, no rotation vs rotating.
    no_rotation = _num_field(
        v45,
        ("test2_cms_rotation.run_a.stats_delta.admission_syn_filtered",
         "test2_cms_rotation.run_a.stats_delta_subset.admission_syn_filtered"),
        (),
        "%s test2 run_a SYN filtered" % V45_NAME,
    )
    rotating = _num_field(
        v45,
        ("test2_cms_rotation.run_b.stats_delta.admission_syn_filtered",
         "test2_cms_rotation.run_b.stats_delta_subset.admission_syn_filtered"),
        (),
        "%s test2 run_b SYN filtered" % V45_NAME,
    )
    cms_labels = ["No rotation\n(run_a)", "Rotating\n(run_b)"]
    cms_values = [no_rotation, rotating]
    xc = np.arange(len(cms_labels))
    bars_b2 = ax_b2.bar(
        xc, cms_values,
        color=[OKABE_ITO["orange"], OKABE_ITO["bluish_green"]],
        edgecolor="#000000", linewidth=0.5,
    )
    ax_b2.set_xticks(xc)
    ax_b2.set_xticklabels(cms_labels)
    ax_b2.set_ylabel("SYNs filtered by CMS admission")
    ax_b2.set_title("(b2) Exp4.5A-2 rotating CMS", loc="left")
    ax_b2.set_ylim(0.0, max(cms_values) * 1.18 if cms_values else 1.0)
    _grid_y(ax_b2)
    for patch, value in zip(bars_b2, cms_values):
        ax_b2.annotate(
            "%s" % format(int(round(value)), ","),
            (patch.get_x() + patch.get_width() / 2.0, value),
            textcoords="offset points", xytext=(0, 2),
            ha="center", va="bottom", fontsize=7.5,
        )

    _save(fig, "fig3_pcap_compound_cms")
    return [PCAP_NAME, RQ2_NAME, V45_NAME]


# --------------------------------------------------------------------------
# FIG4 -- Wave1 vs Wave2 detection + adaptation latency breakdown
# --------------------------------------------------------------------------
def fig4_wave_adaptation(rq3):
    fig, axes = plt.subplots(2, 1, figsize=(10.0, 7.0))
    ax = axes[0]

    attack_specs = [
        ("RUDY", "rudy_B", "exact_rudy"),
        ("SlowRead", "slowread_X", "exact_slowread"),
        ("Feedback", "feedback_tls", "exact_feedback"),
        ("NearVariant", None, "near_variant_feedback"),
        ("Historical", None, "historical_slowheaders"),
    ]
    wave1_values = []
    wave2_values = []
    for disp, w1_key, w2_key in attack_specs:
        if w1_key is None:
            wave1_values.append(float("nan"))
        else:
            wave1_values.append(_num_field(
                rq3,
                ("exp5a.wave1_enforcing.%s.detection_latched" % w1_key,),
                (),
                "%s Wave1 %s detection" % (RQ3_NAME, disp),
            ))
        wave2_values.append(_num_field(
            rq3,
            ("exp5a.wave2.%s.detection_latched" % w2_key,),
            (),
            "%s Wave2 %s detection" % (RQ3_NAME, disp),
        ))
    w1_probe = _get(
        rq3,
        "exp5a.wave1_enforcing.rudy_B.probe_success",
        "exp5a.wave1_vs_wave2.0.wave1_probe_success",
        default=_MISSING,
        where="%s Wave1 RUDY probe" % RQ3_NAME,
    )
    w2_probe = _get(
        rq3,
        "exp5a.wave2.exact_rudy.probe_success",
        "exp5a.wave1_vs_wave2.0.wave2_probe_success",
        default=_MISSING,
        where="%s Wave2 RUDY probe" % RQ3_NAME,
    )

    x = np.arange(len(attack_specs))
    width = 0.38
    bars1 = ax.bar(
        x - width / 2.0, wave1_values, width=width, label="Wave 1",
        color=OKABE_ITO["orange"], edgecolor="#000000", linewidth=0.5,
    )
    bars2 = ax.bar(
        x + width / 2.0, wave2_values, width=width, label="Wave 2",
        color=OKABE_ITO["bluish_green"], edgecolor="#000000", linewidth=0.5,
    )
    _bar_labels(ax, [bars1, bars2], fmt="{:.2f}")
    for xi, (disp, w1_key, _w2) in enumerate(attack_specs):
        if w1_key is None:
            ax.text(xi - width / 2.0, 0.03, "Wave 2\nonly",
                    ha="center", va="bottom", fontsize=7)
    if w1_probe is not _MISSING and w2_probe is not _MISSING:
        p1 = _num(w1_probe, "Wave1 RUDY probe")
        p2 = _num(w2_probe, "Wave2 RUDY probe")
        ax.plot(
            [x[0] - width / 2.0, x[0] + width / 2.0], [p1, p2],
            color=OKABE_ITO["vermilion"], marker="D", linestyle="--",
            linewidth=1.2, markersize=5, label="RUDY probe success",
        )
        ax.annotate(
            "%.2f" % p1, (x[0] - width / 2.0, p1),
            textcoords="offset points", xytext=(-14, 6),
            ha="center", va="bottom", fontsize=7.5,
            color=OKABE_ITO["vermilion"],
        )
        ax.annotate(
            "%.2f" % p2, (x[0] + width / 2.0, p2),
            textcoords="offset points", xytext=(14, 6),
            ha="center", va="bottom", fontsize=7.5,
            color=OKABE_ITO["vermilion"],
        )
    ax.set_xticks(x)
    ax.set_xticklabels([d for d, _, _ in attack_specs])
    ax.set_ylabel("Latched detection rate")
    ax.set_title("(a) Zero-day adaptation: Wave 1 vs Wave 2 detection", loc="left")
    ax.set_ylim(0.0, 1.12)
    _grid_y(ax)
    ax.legend(frameon=False, loc="best")

    # (b) Stacked horizontal adaptation-latency breakdown (ms, linear).
    axb = axes[1]
    adaptation = _get(
        rq3, "exp5a.adaptation", "exp5a.adapt",
        where="%s exp5a adaptation" % RQ3_NAME,
    )
    telemetry = _num_field(
        adaptation, ("telemetry_ms_total", "telemetry_ms", "telemetry"),
        ("telemetry",), "adaptation telemetry",
    )
    retrain = _num_field(
        adaptation, ("retrain_ms",), ("retrain",), "adaptation retrain",
    )
    canary = _num_field(
        adaptation, ("canary_ms",), ("canary",), "adaptation canary",
    )
    shadow = _num_field(
        adaptation, ("shadow_write_ms",), ("shadow_write",),
        "adaptation shadow write",
    )
    flip_us = _get(adaptation, "atomic_flip_us", "atomic_flip",
                   default=_MISSING)
    if flip_us is _MISSING:
        flip_us = _get(rq3, "exp5a.swap.atomic_flip_us", default=_MISSING,
                       where="%s exp5a swap atomic flip" % RQ3_NAME)
    flip_ms = _num(flip_us, "adaptation atomic flip (us)") / 1000.0

    segments = [
        ("Telemetry", telemetry, OKABE_ITO["blue"]),
        ("Retrain", retrain, OKABE_ITO["sky_blue"]),
        ("Canary", canary, OKABE_ITO["orange"]),
        ("Shadow write", shadow, OKABE_ITO["bluish_green"]),
        ("Atomic flip", flip_ms, OKABE_ITO["vermilion"]),
    ]
    total = sum(v for _, v, _ in segments)
    left = 0.0
    small_index = 0
    for label, value, colour in segments:
        axb.barh([0], [value], left=left, height=0.45, color=colour,
                 edgecolor="#000000", linewidth=0.5)
        mid = left + value / 2.0
        if total > 0 and value >= 0.08 * total:
            axb.text(mid, 0, "%s\n%.2f ms" % (label, value),
                     ha="center", va="center", fontsize=7.5, color="#FFFFFF")
        else:
            axb.annotate(
                "%s: %.3f ms" % (label, value),
                (mid, 0), textcoords="offset points",
                xytext=(-4, 10 + 13 * small_index),
                ha="right", va="bottom", fontsize=7.5,
                arrowprops=dict(arrowstyle="-", linewidth=0.6),
            )
            small_index += 1
        left += value
    axb.set_yticks([])
    axb.set_xlabel("Adaptation latency (ms, linear scale)")
    axb.set_title("(b) Adaptation latency breakdown (Exp5A)", loc="left")
    axb.set_xlim(0.0, total * 1.04 if total > 0 else 1.0)
    axb.set_ylim(-0.7, 1.15)
    _grid_y(axb)
    axb.grid(False, axis="x")
    if total > 0:
        axb.text(
            total, 0.42, "total components: %.2f ms" % total,
            ha="right", va="bottom", fontsize=7.5,
        )

    _save(fig, "fig4_wave_adaptation")
    return [RQ3_NAME]


# --------------------------------------------------------------------------
# FIG5 -- poison sweep + label-noise (eta) sweep
# --------------------------------------------------------------------------
def _table_entry(table, x_value):
    for key, entry in table.items():
        try:
            if float(key) == float(x_value):
                return entry
        except (TypeError, ValueError):
            continue
    raise KeyError(
        "sweep table has no entry for x=%r (keys: %s)"
        % (x_value, ", ".join(sorted(str(k) for k in table.keys())))
    )


def _sweep_series(sweep, x_values, mode):
    table = _get(sweep, "table", where="exp5b sweep table")
    fprs, accepts, rollbacks = [], [], []
    for xv in x_values:
        entry = _table_entry(table, xv)
        by_mode = _lookup(entry, mode)
        if by_mode is _MISSING:
            by_mode = entry
        where = "exp5b %s x=%r" % (mode, xv)
        fpr = _get(by_mode, "wave10_golden_normal_fpr", "golden_normal_fpr",
                   default=_MISSING)
        if fpr is _MISSING:
            waves = _get(by_mode, "sequence.waves", "waves", default=[])
            w10 = None
            if isinstance(waves, list):
                for wave in waves:
                    if isinstance(wave, dict) and wave.get("wave") == 10:
                        w10 = wave
                        break
                if w10 is None:
                    raise KeyError(
                        "%s: no verified wave==10 entry in %s" % (RQ3_NAME, where))
            if isinstance(w10, dict):
                fpr = _get(w10, "golden_normal_fpr", default=_MISSING)
        if fpr is _MISSING:
            raise KeyError("%s: wave10 golden_normal_fpr not found" % where)
        acc = _get(by_mode, "accepts", "sequence.accepts")
        rb = _get(by_mode, "rollbacks", "sequence.rollbacks")
        fprs.append(_num(fpr, where + " fpr"))
        accepts.append(_num(acc, where + " accepts"))
        rollbacks.append(_num(rb, where + " rollbacks"))
    return fprs, accepts, rollbacks


def _threshold_from_definition(sweep, key):
    definition = _get(sweep, key, default=None)
    if not isinstance(definition, str):
        return None
    match = re.search(r"0\.\d+", definition)
    return float(match.group(0)) if match else None


def fig5_poison_eta(rq3):
    exp5b = _get(rq3, "exp5b", where="%s exp5b" % RQ3_NAME)
    poison = _get(exp5b, "poison_sweep", where="exp5b.poison_sweep")
    eta = _get(exp5b, "eta_sweep", where="exp5b.eta_sweep")

    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    ax = axes[0]
    p_table = _get(poison, "table", where="poison_sweep.table")
    fractions = _get(poison, "config.fractions", default=_MISSING)
    if fractions is _MISSING:
        fractions = sorted(float(k) for k in p_table.keys())
    guarded_fpr, guarded_acc, guarded_rb = _sweep_series(poison, fractions, "guarded")
    unguarded_fpr, unguarded_acc, unguarded_rb = _sweep_series(
        poison, fractions, "unguarded")

    ax.plot(fractions, unguarded_fpr, marker="o", linewidth=1.6,
            color=OKABE_ITO["vermilion"], label="Unguarded wave-10 FPR")
    ax.plot(fractions, guarded_fpr, marker="s", linewidth=1.6,
            color=OKABE_ITO["bluish_green"], label="Guarded wave-10 FPR")
    for xv, fpr, acc, rb in zip(fractions, unguarded_fpr,
                                unguarded_acc, unguarded_rb):
        ax.annotate(
            "A%d/R%d" % (int(round(acc)), int(round(rb))),
            (xv, fpr), textcoords="offset points", xytext=(0, 8),
            ha="center", va="bottom", fontsize=7.5,
        )
    for xv, fpr, acc, rb in zip(fractions, guarded_fpr,
                                guarded_acc, guarded_rb):
        ax.annotate(
            "A%d/R%d" % (int(round(acc)), int(round(rb))),
            (xv, fpr), textcoords="offset points", xytext=(0, -13),
            ha="center", va="top", fontsize=7.5,
        )
    threshold = _threshold_from_definition(
        poison, "breaking_point_unguarded_definition")
    if threshold is not None:
        ax.axhline(threshold, color="#000000", linestyle=":", linewidth=1.0)
    bp_guarded = _get(poison, "breaking_point_guarded_fraction", default=None)
    bp_unguarded = _get(poison, "breaking_point_unguarded_fraction",
                        default=None)
    if bp_unguarded is not None:
        ax.axvline(float(bp_unguarded), color=OKABE_ITO["vermilion"],
                   linestyle="--", linewidth=1.2)
        ax.annotate(
            "unguarded breaking point: %s" % bp_unguarded,
            (float(bp_unguarded), ax.get_ylim()[1]),
            textcoords="offset points", xytext=(4, -12),
            ha="left", va="top", fontsize=7.5,
            color=OKABE_ITO["vermilion"],
        )
    guarded_note = (
        "guarded breaking point: %s" % bp_guarded
        if bp_guarded is not None
        else "guarded: no breaking point in tested range"
    )
    ax.text(
        0.02, 0.97, guarded_note, transform=ax.transAxes,
        ha="left", va="top", fontsize=7.5, color=OKABE_ITO["bluish_green"],
    )
    ax.set_xlabel("Poison fraction of pool")
    ax.set_ylabel("Wave-10 golden-normal FPR")
    ax.set_title("(a) Exp5B poison sweep (A=accepts, R=rollbacks)", loc="left")
    _grid_y(ax)
    ax.legend(frameon=False, loc="best")

    axb = axes[1]
    e_table = _get(eta, "table", where="eta_sweep.table")
    etas = _get(eta, "config.etas", default=_MISSING)
    if etas is _MISSING:
        etas = sorted(float(k) for k in e_table.keys())
    eta_guarded_fpr, eta_guarded_acc, _eta_guarded_rb = _sweep_series(
        eta, etas, "guarded")
    eta_unguarded_fpr, _eta_unguarded_acc, _eta_unguarded_rb = _sweep_series(
        eta, etas, "unguarded")

    line_acc, = axb.plot(etas, eta_guarded_acc, marker="s", linewidth=1.6,
                         color=OKABE_ITO["bluish_green"],
                         label="Guarded accepts (of 10)")
    axb.set_xlabel("Label-flip rate eta")
    axb.set_ylabel("Guarded accepts (of 10)")
    axb.set_ylim(-0.5, 10.5)
    axb.set_title("(b) Exp5B label-noise sweep", loc="left")
    _grid_y(axb)
    for xv, acc in zip(etas, eta_guarded_acc):
        axb.annotate(
            "%d" % int(round(acc)), (xv, acc),
            textcoords="offset points", xytext=(0, 6),
            ha="center", va="bottom", fontsize=7.5,
        )
    axr = axb.twinx()
    line_fpr, = axr.plot(etas, eta_unguarded_fpr, marker="o", linewidth=1.6,
                         color=OKABE_ITO["vermilion"],
                         label="Unguarded wave-10 FPR")
    axr.set_ylabel("Unguarded wave-10 golden-normal FPR")
    e_threshold = _threshold_from_definition(
        eta, "breaking_point_unguarded_definition")
    if e_threshold is not None:
        axr.axhline(e_threshold, color="#000000", linestyle=":",
                    linewidth=1.0)
    bp_g_eta = _get(eta, "breaking_point_guarded_eta", default=None)
    bp_u_eta = _get(eta, "breaking_point_unguarded_eta", default=None)
    if bp_g_eta is not None:
        axb.axvline(float(bp_g_eta), color=OKABE_ITO["bluish_green"],
                    linestyle="--", linewidth=1.2)
    if bp_u_eta is not None:
        axb.axvline(float(bp_u_eta), color=OKABE_ITO["vermilion"],
                    linestyle="--", linewidth=1.2)
    axb.annotate(
        "guarded breaking eta: %s; unguarded breaking eta: %s"
        % (bp_g_eta, bp_u_eta),
        (0.02, -0.14), textcoords="axes fraction",
        ha="left", va="top", fontsize=7.5,
    )
    handles = [line_acc, line_fpr]
    labels = [h.get_label() for h in handles]
    axb.legend(handles, labels, frameon=False, loc="best")

    _save(fig, "fig5_poison_eta")
    return [RQ3_NAME]


# --------------------------------------------------------------------------
# FIG6 -- hot-swap continuity (Exp5C) + CPU isolation (RQ4)
# --------------------------------------------------------------------------
def _percent(value, where):
    rate = _num(value, where)
    if 0.0 <= rate <= 1.0:
        return rate * 100.0
    if 1.0 < rate <= 100.0:
        return rate
    raise KeyError("%s: completion rate out of range: %r" % (where, value))


def _affinity_str(value):
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value) or "not reported"
    if value is None:
        return "not reported"
    if isinstance(value, dict):
        inner = _get(value, "cpus", "affinity", "taskset", default=_MISSING)
        return _affinity_str(inner) if inner is not _MISSING else str(value)
    return str(value)


def fig6_hotswap_cpu(rq3, rq4):
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    ax = axes[0]
    comparison = _get(
        rq3, "exp5c.comparison",
        where="%s exp5c.comparison" % RQ3_NAME,
    )
    sides = [
        ("baseline_no_swaps", "Baseline"),
        ("with_swaps", "With swaps"),
    ]
    completion, p95_values, keepalive_texts, x_labels = [], [], [], []
    for key, disp in sides:
        where = "%s exp5c.comparison.%s" % (RQ3_NAME, key)
        rate = _get(
            comparison, "%s.completion_rate" % key,
            "%s.completion_pct" % key,
            "%s.completion" % key,
            default=_MISSING, where=where,
        )
        if rate is _MISSING:
            rate = _get(rq3, "exp5c.%s.completion_rate" % key, where=where)
        completion.append(_percent(rate, where + " completion"))
        p95_values.append(_num_field(
            comparison, ("%s.p95_ms" % key, "%s.p95_latency_ms" % key),
            ("p95",), where + " p95",
        ))
        survived = _get(
            comparison, "%s.keepalive_survived" % key, default=_MISSING)
        connected = _get(
            comparison, "%s.keepalive_connected" % key, default=_MISSING)
        if survived is _MISSING or connected is _MISSING:
            holder = _lookup(rq3, "exp5c.%s.keepalive" % key)
            if isinstance(holder, dict):
                if survived is _MISSING:
                    survived = _get(holder, "survived", default=_MISSING)
                if connected is _MISSING:
                    connected = _get(holder, "connected", default=_MISSING)
        if survived is _MISSING or connected is _MISSING:
            keepalive_texts.append("keepalive: n/r")
        else:
            keepalive_texts.append(
                "keepalive %d/%d" % (int(round(_num(survived, where))),
                                     int(round(_num(connected, where))))
            )
        swaps = _get(comparison, "%s.swaps" % key, default=_MISSING)
        if swaps is _MISSING:
            x_labels.append(disp)
        else:
            x_labels.append("%s\n(swaps=%d)" % (disp, int(round(_num(swaps, where)))))

    x = np.arange(len(sides))
    bars = ax.bar(
        x, completion,
        color=[OKABE_ITO["sky_blue"], OKABE_ITO["bluish_green"]],
        edgecolor="#000000", linewidth=0.5,
    )
    ax.set_xticks(x)
    ax.set_xticklabels(x_labels)
    ax.set_ylabel("Completion (%)")
    ax.set_title("(a) Exp5C hot-swap continuity", loc="left")
    ax.set_ylim(0.0, 100.0)
    _grid_y(ax)
    for patch, value, note in zip(bars, completion, keepalive_texts):
        ax.annotate(
            "%.2f%%" % value,
            (patch.get_x() + patch.get_width() / 2.0, value),
            textcoords="offset points", xytext=(0, 2),
            ha="center", va="bottom", fontsize=8,
        )
        ax.text(
            patch.get_x() + patch.get_width() / 2.0, max(0.0, value - 10.0),
            note, ha="center", va="top", fontsize=8, color="#FFFFFF",
        )
    axr = ax.twinx()
    axr.plot(x, p95_values, color=OKABE_ITO["vermilion"], marker="D",
             linewidth=1.4, markersize=5, label="p95 latency")
    axr.set_ylabel("p95 latency (ms)")
    if p95_values:
        axr.set_ylim(0.0, max(p95_values) * 1.30)
        for xi, value in zip(x, p95_values):
            axr.annotate(
                "%.2f ms" % value, (xi, value),
                textcoords="offset points", xytext=(0, 7),
                ha="center", va="bottom", fontsize=7.5,
                color=OKABE_ITO["vermilion"],
            )

    # (b) CPU isolation from RQ4 (twin axis: p95 bars + req/s markers).
    axb = axes[1]
    cpu_container = _get(
        rq4,
        "cpu_isolation", "cpu_isolation_conditions", "cpu_conditions",
        "isolation",
        where="%s cpu_isolation container" % RQ4_NAME,
    )
    if isinstance(cpu_container, dict) and isinstance(cpu_container.get("conditions"), dict):
        cpu_container = cpu_container["conditions"]
    condition_specs = [
        ("idle", ["idle", "idle_load", "no_load"], "Idle"),
        ("pinned", ["pinned", "taskset_pinned", "pinned_cpus"], "Pinned"),
        ("unpinned", ["unpinned", "no_affinity", "floating",
                      "unpinned_cpus"], "Unpinned"),
    ]
    cond_labels, cond_p95, cond_req = [], [], []
    for _key, aliases, disp in condition_specs:
        entry = _MISSING
        for alias in aliases:
            entry = _lookup(cpu_container, alias)
            if entry is not _MISSING:
                break
        if entry is _MISSING:
            raise KeyError(
                "%s: cpu_isolation condition %r not found (tried %s); "
                "available keys: [%s]"
                % (RQ4_NAME, disp, ", ".join(aliases),
                   ", ".join(sorted(str(k) for k in cpu_container.keys()))
                   if isinstance(cpu_container, dict)
                   else type(cpu_container).__name__)
            )
        where = "%s cpu_isolation.%s" % (RQ4_NAME, disp)
        _p95_direct = _get(entry, "live_multi.p95_ms", default=_MISSING)
        if _p95_direct is not _MISSING:
            cond_p95.append(_num(_p95_direct, where + " p95"))
            _req_direct = _get(entry, "ab.parsed.requests_per_sec", default=_MISSING)
            cond_req.append(_num(_req_direct, where + " req/s") if _req_direct is not _MISSING else _num_field(entry, ("req_per_s", "requests_per_s", "throughput_rps", "request_rate_per_s", "rps", "req_s"), ("req", "rps"), where + " req/s"))
            affinity = _get(entry, "cp.affinity_text", "affinity", "cpuset", "cpus", "taskset", "pinned_cpus", "cpu_affinity", default="not reported")
            cond_labels.append("%s\n%s" % (disp, _affinity_str(affinity)))
            continue
        cond_p95.append(_num_field(
            entry,
            ("p95_ms", "p95_latency_ms", "p95_latency", "latency_p95_ms",
             "p95"),
            ("p95",), where + " p95",
        ))
        cond_req.append(_num_field(
            entry,
            ("req_per_s", "requests_per_s", "throughput_rps",
             "request_rate_per_s", "rps", "req_s"),
            ("req", "rps"), where + " req/s",
        ))
        affinity = _get(
            entry, "affinity", "cpuset", "cpus", "taskset", "pinned_cpus",
            "cpu_affinity", default="not reported",
        )
        cond_labels.append("%s\n%s" % (disp, _affinity_str(affinity)))

    xc = np.arange(len(condition_specs))
    bars_c = axb.bar(
        xc, cond_p95, color=OKABE_ITO["orange"],
        edgecolor="#000000", linewidth=0.5,
    )
    axb.set_xticks(xc)
    axb.set_xticklabels(cond_labels, fontsize=7.5)
    axb.set_ylabel("p95 latency (ms)")
    axb.set_title("(b) CPU isolation (RQ4)", loc="left")
    _grid_y(axb)
    _bar_labels(axb, [bars_c], fmt="{:.2f}")
    if cond_p95:
        axb.set_ylim(0.0, max(cond_p95) * 1.18)
    axbr = axb.twinx()
    axbr.plot(xc, cond_req, color=OKABE_ITO["blue"], marker="o",
              linewidth=1.4, markersize=5, label="Requests/s")
    axbr.set_ylabel("Requests/s")
    if cond_req:
        axbr.set_ylim(0.0, max(cond_req) * 1.25)
        for xi, value in zip(xc, cond_req):
            axbr.annotate(
                "%s" % format(int(round(value)), ","),
                (xi, value), textcoords="offset points", xytext=(0, 6),
                ha="center", va="bottom", fontsize=7.5,
                color=OKABE_ITO["blue"],
            )

    _save(fig, "fig6_hotswap_cpu")
    return [RQ3_NAME, RQ4_NAME]


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rq4 = _load_receipt(RQ4_NAME)
    rq3 = _load_receipt(RQ3_NAME)
    pcap = _load_receipt(PCAP_NAME)
    rq2 = _load_receipt(RQ2_NAME)
    v45 = _load_receipt(V45_NAME)

    provenance = []
    provenance.append(("FIG1", fig1_architecture()))
    provenance.append(("FIG2", fig2_bench_offload(rq4, rq3, pcap)))
    provenance.append(("FIG3", fig3_pcap_compound_cms(pcap, rq2, v45)))
    provenance.append(("FIG4", fig4_wave_adaptation(rq3)))
    provenance.append(("FIG5", fig5_poison_eta(rq3)))
    provenance.append(("FIG6", fig6_hotswap_cpu(rq3, rq4)))

    for fig_label, files in provenance:
        listing = ", ".join(files) if files else "(none: architecture labels only)"
        print("%s <- %s" % (fig_label, listing), flush=True)


if __name__ == "__main__":
    main()