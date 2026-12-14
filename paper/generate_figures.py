"""OrthoGuard-XDP Phase 7E (v2) paper figures (generate_figures.py).

Run (from the repository root, with the project venv python):

    /home/usertiendat/.venvs/orthoguard/bin/python paper/generate_figures.py

The primary agent cleans ``paper/figures/`` before running this script.
Outputs are exactly the seven v2 stems below, each as PDF + PNG at
dpi=300, in ``paper/figures/``::

    fig1_v2_architecture
    fig2_rq1_real_pcap
    fig3_active_teardown_and_flood
    fig4_whitebox_eot_and_modern_benign
    fig5_rq3_zero_day_and_circuit_breaker
    fig6_rq3_poisoning_and_hotswap
    fig7_rq4_kernel_and_isolation

No other figure files are written.  In addition this script writes
``docs/receipts/phase7f-figures-manifest.txt`` (one LF-terminated line
per figure: provenance sources plus the on-disk byte sizes of the PDF
and PNG just written) and prints one provenance line per figure to
stdout in the existing style (``FIGn <- receipt.json,...``).

Anti-paperware discipline (preserved from the Phase 7D1 QA pattern):
every plotted number is loaded dynamically from ``docs/receipts/*.json``
at runtime through the strict ``_get`` / ``_find`` / ``_num`` helpers
with the ``_RAISE`` sentinel.  A missing required receipt or key raises
``FileNotFoundError`` / ``KeyError`` listing the expected path; nothing
silently defaults to 0.  The only literals in this file are axis and
layout constants, labels, colours and the FIG1 diagram text.  No metric
value is hardcoded.

Receipt key paths used (verified against the files on disk; each value
is read through its single explicit path):

    phase7d1-pcap-rq1.json
        primary_metrics.models.<model>.metrics.{recall,f1,fpr}
        primary_metrics.models.<og>.tier1_offload.offload_all
        primary_metrics.models.<baseline>.tier1_offload.applicable
        (the brief's ``tg_all`` shorthand resolves on disk to the
        ``tier1_offload.offload_all`` fraction; baselines record
        ``applicable == False`` and are plotted as ``n/a``)

    phase7b-dataplane-verify.json
        tests.7B-2.runs.<mode>/<attack>.probe.probe_success_completed
        tests.7B-4.stats_delta.{syn_stateless_passed,
                                unsolicited_ack_filtered,flow_creates}

    phase7d1-live-align.json
        check_7d1_3.models.<model>.runs.<B2|B4>.probe_success
        check_7d1_3.compound.stats_delta.{syn_stateless_passed,
            unsolicited_ack_filtered,flow_creates}
        check_7d1_1.live_benign.subgroups
        check_7d1_1.live_benign.models.og_bidir.benign.<subgroup>.
            {live_fpr_proxy,live_offload.packet_frac}

    phase7d2-rq3-eval.json
        exp7d2_a.wave0_check.probe_success
        exp7d2_a.wave2.slowread.probe_success
        exp7d2_b.b0.windows.<window>.{events,
            false_attack_rate_gated,false_attack_rate_ungated}
        exp7d2_b.{eta_sweep,poison_sweep}.config.{etas,fractions}
        exp7d2_b.{eta_sweep,poison_sweep}.table.<x>.<mode>.final.golden_fpr
            (sweep table keys contain dots, so they are matched by the
            float-key ``_table_entry`` helper, never by dotted path)
        exp7d2_b.eta_sweep.breaking_point_{guarded,unguarded}_eta
        exp7d2_b.poison_sweep.breaking_point_{guarded,unguarded}_fraction
        exp7d2_c.run{1_no_breaker,2_breaker}.generator.completion_rate
        exp7d2_c.run{1_no_breaker,2_breaker}.probe_success
        exp7d2_d.with_swaps.swaps[].{shadow_write_ms,atomic_flip_us}

    phase7f-rq4-eval.json
        bench.<model>.{kernel_median_ns,kernel_iqr_ns} for <model> in
            {noop, vanilla, advtrain, og_fast_pure, og_fast, og_slow}
        bench.egress_tc_bench.attempts.0.json.kernel_duration_ns_per_pkt
            (median only; egress IQR not recorded in receipt; bar shown without error bar (recorded absence, not imputed))
        effective_latency.regimes.<regime>.L_eff_ns
        cpu_isolation.conditions.<condition>.{ab_requests_per_sec,p95_ms}
            (ab_requests_per_sec is the primary req/s field used: the
            eval script sets both top-level requests_per_sec and
            ab_requests_per_sec to the same parsed ApacheBench
            "Requests per second" value, and its summary prints
            ab_requests_per_sec as req/s_ab)

Figures
-------
FIG1 architecture diagram (labels only, no plotted data).
FIG2 real-PCAP full-denominator Recall/F1, clean FPR and Tier-1 offload.
FIG3 active-teardown probe survival and Layer-0 flood counters.
FIG4 white-box EoT probe success and live modern-benign subgroups.
FIG5 zero-day wave probe, natural false-attack rates, circuit breaker.
FIG6 label-noise/poison sweeps (golden FPR) and hot-swap timings.
FIG7 kernel bench medians with IQR, effective-latency regimes, CPU load.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch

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
MANIFEST_PATH = RECEIPTS / "phase7f-figures-manifest.txt"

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

PCAP_NAME = "phase7d1-pcap-rq1.json"
DATAPLANE_NAME = "phase7b-dataplane-verify.json"
LIVE_NAME = "phase7d1-live-align.json"
RQ3_NAME = "phase7d2-rq3-eval.json"
RQ4_NAME = "phase7f-rq4-eval.json"


# --------------------------------------------------------------------------
# Strict receipt access helpers (preserved 7D1 pattern: _get/_find/_num
# with the _RAISE sentinel; a missing required key always raises).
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


def _frac(value, where):
    """A receipt fraction that must lie in [0, 1]; anything else raises."""
    frac = _num(value, where)
    if 0.0 <= frac <= 1.0:
        return frac
    raise KeyError("%s: fraction out of range [0, 1]: %r" % (where, value))


def _int_value(value, where):
    return int(round(_num(value, where)))


def _load_receipt(name):
    path = RECEIPTS / name
    if not path.is_file():
        raise FileNotFoundError(
            "Required receipt missing: %s -- run the owning experiment "
            "first (the primary agent runs the Phase 7 experiments "
            "before figures)" % path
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


def _fmt_breaking(value, where):
    """Format a receipt breaking-point field (required key, may be null)."""
    if value is None:
        return "none in tested range"
    return "%g" % _num(value, where)


def _table_entry(table, x_value):
    """Sweep-table row whose string key parses to ``x_value`` (float match)."""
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


# --------------------------------------------------------------------------
# FIG1 -- architecture diagram (labels only, no plotted data)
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
    fig, ax = plt.subplots(figsize=(10.0, 5.6))
    ax.set_xlim(0.0, 10.0)
    ax.set_ylim(0.0, 5.6)
    ax.axis("off")

    # Client -> transit -> victim NIC (single-NIC topology).
    _box(ax, 0.20, 3.85, 1.45, 0.85, "Client\nog_att",
         OKABE_ITO["orange"], fontsize=8.5)
    _box(ax, 2.00, 3.85, 1.45, 0.85, "og_mid\n(transit)",
         OKABE_ITO["sky_blue"], fontsize=8.5)
    _arrow(ax, (1.65, 4.27), (1.98, 4.27))
    _arrow(ax, (3.45, 4.27), (4.08, 4.27))

    # og_vic:veth_vic single-NIC container holding XDP ingress + tc egress.
    ax.add_patch(
        FancyBboxPatch(
            (3.90, 2.05), 5.90, 3.20,
            boxstyle="round,pad=0.04,rounding_size=0.10",
            facecolor="none",
            edgecolor=OKABE_ITO["blue"],
            linewidth=1.4,
        )
    )
    ax.text(
        6.85, 5.02, "og_vic : veth_vic (single NIC)",
        ha="center", va="center", fontsize=9, weight="bold",
        color=OKABE_ITO["blue"],
    )
    ax.text(
        4.15, 4.62, "XDP ingress",
        ha="left", va="center", fontsize=8, weight="bold",
    )
    _box(ax, 4.15, 3.80, 1.55, 0.68, "Layer-0 gate",
         OKABE_ITO["sky_blue"], fontsize=7.5)
    _box(ax, 5.85, 3.80, 1.55, 0.68, "Tier1 robust",
         OKABE_ITO["bluish_green"], fontsize=7.5)
    _box(ax, 7.55, 3.80, 1.95, 0.68, "Tier2\n6+6+6 MTD",
         OKABE_ITO["bluish_green"], fontsize=7.5)
    _arrow(ax, (5.70, 4.14), (5.83, 4.14))
    _arrow(ax, (7.40, 4.14), (7.53, 4.14))

    _box(ax, 4.15, 2.75, 2.30, 0.65, "tc egress",
         OKABE_ITO["yellow"], fontsize=8)
    _box(ax, 6.75, 2.75, 2.75, 0.65, "Actions: RST teardown /\nSOFT :8443",
         OKABE_ITO["reddish_purple"], fontsize=7.5)
    _arrow(ax, (4.92, 3.80), (4.92, 3.42))            # ingress -> tc egress
    _arrow(ax, (6.45, 3.07), (6.73, 3.07))            # tc egress -> actions
    _arrow(ax, (8.52, 3.80), (8.52, 3.42))            # Tier2 -> actions

    # Control-plane loop below the NIC.
    loop_labels = [
        ("forensic\ntelemetry", OKABE_ITO["sky_blue"]),
        ("continual\nlearner", OKABE_ITO["orange"]),
        ("canary", OKABE_ITO["yellow"]),
        ("hot-swap", OKABE_ITO["bluish_green"]),
        ("circuit\nbreaker", OKABE_ITO["vermilion"]),
    ]
    x0 = 0.55
    step = 1.85
    width = 1.65
    top_y = 1.40
    for i, (label, colour) in enumerate(loop_labels):
        bx = x0 + i * step
        _box(ax, bx, 0.75, width, 0.65, label, colour, fontsize=7.5)
        if i + 1 < len(loop_labels):
            _arrow(ax, (bx + width, 1.07), (bx + step, 1.07))
    # NIC telemetry feeds the loop; the loop feeds back into the NIC.
    _arrow(ax, (4.90, 2.05), (1.37, 1.42), rad=0.18)
    _arrow(ax, (8.90, 1.40), (8.90, 2.03))
    ax.text(
        9.02, 1.72, "feeds back", ha="left", va="center",
        fontsize=7, style="italic",
    )

    _save(fig, "fig1_v2_architecture")
    return []


# --------------------------------------------------------------------------
# FIG2 -- real-PCAP Recall/F1 (full denominator), clean FPR, Tier-1 offload
# --------------------------------------------------------------------------
_PCAPP_MODELS = [
    # (receipt key, display label, is_og)
    ("vanilla", "Vanilla", False),
    ("advtrain", "AdvTrain", False),
    ("costaware_static", "CostAware-\nStatic", False),
    ("og_nomtd", "OG-NoMTD", True),
    ("og_unidir", "OG-Unidir", True),
    ("og_bidir", "OG-Bidir", True),
]


def fig2_rq1_real_pcap(pcap):
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    labels = [disp for _, disp, _ in _PCAPP_MODELS]
    recalls, f1s, fprs, offload_pcts = [], [], [], []
    for key, _disp, is_og in _PCAPP_MODELS:
        where = "%s primary_metrics.models.%s" % (PCAP_NAME, key)
        mets = "primary_metrics.models.%s.metrics" % key
        recalls.append(_frac(_get(pcap, mets + ".recall", where=where),
                             where + " recall"))
        f1s.append(_frac(_get(pcap, mets + ".f1", where=where),
                         where + " f1"))
        fprs.append(_frac(_get(pcap, mets + ".fpr", where=where),
                          where + " fpr"))
        if is_og:
            off = _frac(
                _get(pcap,
                     "primary_metrics.models.%s.tier1_offload.offload_all"
                     % key, where=where),
                where + " tier1_offload.offload_all",
            )
            offload_pcts.append(off * 100.0)
        else:
            applicable = _get(
                pcap,
                "primary_metrics.models.%s.tier1_offload.applicable" % key,
                where=where,
            )
            if applicable is not False:
                raise KeyError(
                    "%s: expected tier1_offload.applicable == False for "
                    "baseline %r, got %r" % (where, key, applicable)
                )
            offload_pcts.append(0.0)

    ax = axes[0]
    x = np.arange(len(labels))
    width = 0.38
    bars_r = ax.bar(
        x - width / 2.0, recalls, width=width, label="Recall (full denom.)",
        color=OKABE_ITO["blue"], edgecolor="#000000", linewidth=0.5,
    )
    bars_f = ax.bar(
        x + width / 2.0, f1s, width=width, label="F1 (full denom.)",
        color=OKABE_ITO["orange"], edgecolor="#000000", linewidth=0.5,
    )
    _bar_labels(ax, [bars_r, bars_f], fmt="{:.3f}")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=20, ha="right", fontsize=7.5)
    ax.set_ylabel("Score (0-1)")
    ax.set_title("(a) Real-PCAP full-denominator Recall and F1", loc="left")
    _panel_a_top = max(recalls + f1s) * 1.30 if (recalls or f1s) else 1.0
    ax.set_ylim(0.0, _panel_a_top if _panel_a_top > 0 else 1.0)
    _grid_y(ax)
    ax.legend(frameon=False, loc="best")

    axb = axes[1]
    axr = axb.twinx()
    bars_fpr = axb.bar(
        x - width / 2.0, fprs, width=width, label="Clean FPR (primary)",
        color=OKABE_ITO["sky_blue"], edgecolor="#000000", linewidth=0.5,
    )
    bars_off = axr.bar(
        x + width / 2.0, offload_pcts, width=width,
        label="Tier-1 offload % (offload_all)",
        color=OKABE_ITO["bluish_green"], edgecolor="#000000", linewidth=0.5,
    )
    for xi, fpr_val in zip(x, fprs):
        axb.annotate(
            "%.3f" % fpr_val,
            (xi - width / 2.0, fpr_val),
            textcoords="offset points", xytext=(0, 14),
            ha="center", va="bottom", fontsize=7.5,
        )
    for xi, (_key, _disp, is_og), val in zip(x, _PCAPP_MODELS, offload_pcts):
        if is_og:
            axr.annotate(
                "%.2f%%" % val,
                (xi + width / 2.0, val),
                textcoords="offset points", xytext=(0, 2),
                ha="center", va="bottom", fontsize=7.5,
            )
        else:
            axr.annotate(
                "n/a",
                (xi + width / 2.0, 0.0),
                textcoords="offset points", xytext=(0, 2),
                ha="center", va="bottom", fontsize=7.5,
            )
    axb.set_xticks(x)
    axb.set_xticklabels(labels, rotation=20, ha="right", fontsize=7.5)
    axb.set_ylabel("Clean FPR (primary, 0-1 scale)")
    axr.set_ylabel("Tier-1 offload (%)")
    axb.set_title("(b) Clean FPR and Tier-1 offload", loc="left")
    axb.set_ylim(0.0, max(fprs) * 1.35 if fprs and max(fprs) > 0 else 1.0)
    axr.set_ylim(
        0.0, max(offload_pcts) * 1.35 if offload_pcts and max(offload_pcts) > 0 else 100.0
    )
    _grid_y(axb)
    handles = [bars_fpr, bars_off]
    axb.legend(handles, [h.get_label() for h in handles],
               frameon=False, loc="best")

    _save(fig, "fig2_rq1_real_pcap")
    return [PCAP_NAME]


# --------------------------------------------------------------------------
# FIG3 -- active teardown probe survival + Layer-0 flood counters
# --------------------------------------------------------------------------
def fig3_active_teardown_and_flood(dataplane, live):
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    ax = axes[0]

    attacks = [
        ("slowloris", "Slowloris"),
        ("rudy", "RUDY"),
        ("slow_read", "SlowRead"),
    ]
    mode_specs = [("hard_drop", "HardDrop"),
                  ("active_teardown", "ActiveTeardown")]
    # Only modes actually recorded under tests.7B-2.runs are plotted.  The
    # two required modes above always raise if absent; an undefended mode
    # is appended only when such runs are present in the receipt.
    runs = _get(dataplane, "tests.7B-2.runs",
                where="%s tests.7B-2.runs" % DATAPLANE_NAME)
    if not isinstance(runs, dict):
        raise KeyError("%s: tests.7B-2.runs is not a mapping" % DATAPLANE_NAME)
    known = [m for m, _ in mode_specs]
    for run_key in sorted(runs.keys()):
        prefix = str(run_key).split("/")[0]
        if prefix in known:
            continue
        if "undefended" in _norm(prefix) or "no_defense" in _norm(prefix):
            mode_specs.append((prefix, "Undefended"))
            known.append(prefix)

    values_by_mode = {}
    for mode_key, _disp in mode_specs:
        row = []
        for attack_key, _adisp in attacks:
            where = "%s tests.7B-2.runs.%s/%s probe" % (
                DATAPLANE_NAME, mode_key, attack_key)
            row.append(_frac(
                _get(dataplane,
                     "tests.7B-2.runs.%s/%s.probe.probe_success_completed"
                     % (mode_key, attack_key), where=where),
                where,
            ))
        values_by_mode[mode_key] = row

    mode_colours = [OKABE_ITO["vermilion"], OKABE_ITO["bluish_green"],
                    OKABE_ITO["black"]]
    x = np.arange(len(attacks))
    n_modes = len(mode_specs)
    width = 0.38
    for j, (mode_key, disp) in enumerate(mode_specs):
        offset = (j - (n_modes - 1) / 2.0) * width
        bars = ax.bar(
            x + offset, values_by_mode[mode_key], width=width, label=disp,
            color=mode_colours[j % len(mode_colours)],
            edgecolor="#000000", linewidth=0.5,
        )
        _bar_labels(ax, [bars], fmt="{:.2f}")
    ax.set_xticks(x)
    ax.set_xticklabels([disp for _, disp in attacks])
    ax.set_ylabel("Probe success (fraction completed)")
    ax.set_title("(a) Probe survival by attack and mode (7B-2)", loc="left")
    ax.set_ylim(0.0, 1.12)
    _grid_y(ax)
    ax.legend(frameon=False, loc="best")

    # (b) Layer-0 flood counters: 7B-4 flood vs 7D1 compound window.
    axb = axes[1]
    sources = [
        ("7B-4 flood", dataplane, "tests.7B-4.stats_delta", DATAPLANE_NAME),
        ("7D1 compound", live, "check_7d1_3.compound.stats_delta", LIVE_NAME),
    ]
    metric_specs = [
        ("syn_stateless_passed", "SYN stateless\npassed"),
        ("unsolicited_ack_filtered", "Unsolicited ACK\nfiltered"),
    ]
    flow_text_parts = []
    flood_values = {}
    for src_label, data, prefix, receipt_name in sources:
        row = []
        for metric_key, _mdisp in metric_specs:
            where = "%s %s.%s" % (receipt_name, prefix, metric_key)
            row.append(_num(_get(data, "%s.%s" % (prefix, metric_key),
                                 where=where), where))
        flood_values[src_label] = row
        flow_where = "%s %s.flow_creates" % (receipt_name, prefix)
        flow_creates = _int_value(
            _get(data, "%s.flow_creates" % prefix, where=flow_where),
            flow_where,
        )
        flow_text_parts.append("%s: %s" % (src_label, format(flow_creates, ",")))

    src_colours = [OKABE_ITO["blue"], OKABE_ITO["orange"]]
    xb = np.arange(len(metric_specs))
    width_b = 0.38
    for j, (src_label, _data, _prefix, _name) in enumerate(sources):
        offset = (j - (len(sources) - 1) / 2.0) * width_b
        bars = axb.bar(
            xb + offset, flood_values[src_label], width=width_b,
            label=src_label, color=src_colours[j],
            edgecolor="#000000", linewidth=0.5,
        )
        for patch in bars:
            height = patch.get_height()
            axb.annotate(
                format(int(round(height)), ","),
                (patch.get_x() + patch.get_width() / 2.0, height),
                textcoords="offset points", xytext=(0, 2),
                ha="center", va="bottom", fontsize=7.5,
            )
    axb.set_xticks(xb)
    axb.set_xticklabels([disp for _, disp in metric_specs])
    axb.set_ylabel("Packets (stats delta)")
    axb.set_title("(b) Layer-0 flood counters", loc="left")
    all_flood = [v for row in flood_values.values() for v in row]
    axb.set_ylim(0.0, max(all_flood) * 1.22 if all_flood else 1.0)
    _grid_y(axb)
    axb.legend(frameon=False, loc="best")
    axb.text(
        0.02, 0.97, "flow_creates delta: " + "; ".join(flow_text_parts),
        transform=axb.transAxes, ha="left", va="top", fontsize=7.5,
    )

    _save(fig, "fig3_active_teardown_and_flood")
    return [DATAPLANE_NAME, LIVE_NAME]


# --------------------------------------------------------------------------
# FIG4 -- white-box EoT probe success + live modern-benign subgroups
# --------------------------------------------------------------------------
def fig4_whitebox_eot_and_modern_benign(live):
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    ax = axes[0]

    models = [
        ("vanilla", "Vanilla"),
        ("advtrain", "AdvTrain"),
        ("og_nomtd", "OG-NoMTD"),
        ("og_bidir", "OG-Bidir"),
    ]
    budgets = [("B2", OKABE_ITO["blue"]), ("B4", OKABE_ITO["vermilion"])]
    values = {}
    for model_key, _disp in models:
        row = []
        for budget, _colour in budgets:
            where = "%s check_7d1_3.models.%s.runs.%s probe_success" % (
                LIVE_NAME, model_key, budget)
            row.append(_frac(
                _get(live,
                     "check_7d1_3.models.%s.runs.%s.probe_success"
                     % (model_key, budget), where=where),
                where,
            ))
        values[model_key] = row

    x = np.arange(len(models))
    width = 0.38
    for j, (budget, colour) in enumerate(budgets):
        offset = (j - (len(budgets) - 1) / 2.0) * width
        bars = ax.bar(
            x + offset, [values[m][j] for m, _ in models], width=width,
            label=budget, color=colour,
            edgecolor="#000000", linewidth=0.5,
        )
        _bar_labels(ax, [bars], fmt="{:.2f}")
    ax.set_xticks(x)
    ax.set_xticklabels([disp for _, disp in models])
    ax.set_ylabel("EoT probe success")
    ax.set_title("(a) White-box EoT probe success (7D1-3)", loc="left")
    ax.set_ylim(0.0, 1.12)
    _grid_y(ax)
    ax.legend(frameon=False, loc="best")

    # (b) Live benign subgroups for OG-Bidir: FPR proxy + offload %.
    axb = axes[1]
    axr = axb.twinx()
    subgroup_specs = [
        ("chaos_noise", "chaos"),
        ("chunked_upload", "chunked"),
        ("flash", "flash"),
        ("http2", "http2"),
        ("normal", "normal"),
        ("sse", "sse"),
    ]
    recorded = _get(live, "check_7d1_1.live_benign.subgroups",
                    where="%s check_7d1_1.live_benign.subgroups" % LIVE_NAME)
    if not isinstance(recorded, list):
        raise KeyError(
            "%s: check_7d1_1.live_benign.subgroups is not a list" % LIVE_NAME)
    fprs, offloads = [], []
    benign_prefix = "check_7d1_1.live_benign.models.og_bidir.benign"
    for sub_key, _disp in subgroup_specs:
        if sub_key not in recorded:
            raise KeyError(
                "%s: subgroup %r not in recorded subgroups list %r"
                % (LIVE_NAME, sub_key, recorded))
        where = "%s %s.%s" % (LIVE_NAME, benign_prefix, sub_key)
        fprs.append(_frac(
            _get(live, "%s.%s.live_fpr_proxy" % (benign_prefix, sub_key),
                 where=where + " live_fpr_proxy"),
            where + " live_fpr_proxy",
        ))
        offloads.append(_frac(
            _get(live, "%s.%s.live_offload.packet_frac"
                 % (benign_prefix, sub_key),
                 where=where + " live_offload.packet_frac"),
            where + " live_offload.packet_frac",
        ) * 100.0)

    xb = np.arange(len(subgroup_specs))
    bars_fpr = axb.bar(
        xb - width / 2.0, fprs, width=width, label="Live FPR proxy",
        color=OKABE_ITO["sky_blue"], edgecolor="#000000", linewidth=0.5,
    )
    bars_off = axr.bar(
        xb + width / 2.0, offloads, width=width, label="Offload % (live)",
        color=OKABE_ITO["bluish_green"], edgecolor="#000000", linewidth=0.5,
    )
    for xi, fpr_val in zip(xb, fprs):
        axb.annotate(
            "%.3f" % fpr_val, (xi - width / 2.0, fpr_val),
            textcoords="offset points", xytext=(0, 14),
            ha="center", va="bottom", fontsize=7.5,
        )
    for xi, off_val in zip(xb, offloads):
        axr.annotate(
            "%.1f%%" % off_val, (xi + width / 2.0, off_val),
            textcoords="offset points", xytext=(0, 2),
            ha="center", va="bottom", fontsize=7.5,
        )
    axb.set_xticks(xb)
    axb.set_xticklabels([disp for _, disp in subgroup_specs])
    axb.set_ylabel("Live FPR proxy")
    axr.set_ylabel("Offload (%)")
    axb.set_title("(b) OG-Bidir modern-benign subgroups (7D1-1)", loc="left")
    axb.set_ylim(0.0, max(fprs) * 1.35 if fprs and max(fprs) > 0 else 1.0)
    axr.set_ylim(0.0, max(offloads) * 1.22 if offloads and max(offloads) > 0 else 100.0)
    _grid_y(axb)
    handles = [bars_fpr, bars_off]
    axb.legend(handles, [h.get_label() for h in handles],
               frameon=False, loc="best")

    _save(fig, "fig4_whitebox_eot_and_modern_benign")
    return [LIVE_NAME]


# --------------------------------------------------------------------------
# FIG5 -- zero-day adaptation, natural FAR, circuit breaker (Exp7D2 A/B0/C)
# --------------------------------------------------------------------------
def fig5_rq3_zero_day_and_circuit_breaker(rq3):
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    ax = axes[0]

    # (a) Slowread probe (Wave0 vs Wave2), then a visual gap, then natural
    # FAR gated/ungated per ExpB0 window.  Event counts are annotated from
    # the receipt on every FAR tick label.
    positions, labels, values, colours = [], [], [], []
    probe_specs = [
        ("exp7d2_a.wave0_check.probe_success", "Wave0\nslowread probe",
         OKABE_ITO["orange"]),
        ("exp7d2_a.wave2.slowread.probe_success", "Wave2\nslowread probe",
         OKABE_ITO["bluish_green"]),
    ]
    pos = 0
    for path, disp, colour in probe_specs:
        where = "%s %s" % (RQ3_NAME, path)
        positions.append(pos)
        labels.append(disp)
        values.append(_frac(_get(rq3, path, where=where), where))
        colours.append(colour)
        pos += 1
    gap_pos = pos
    pos += 1  # visual gap between probe bars and FAR bars (layout only)

    far_windows = [("chaos", "chaos"), ("severe_chaos", "severe chaos"),
                   ("flash", "flash")]
    far_colours = {"gated": OKABE_ITO["sky_blue"],
                   "ungated": OKABE_ITO["vermilion"]}
    for win_key, disp in far_windows:
        prefix = "exp7d2_b.b0.windows.%s" % win_key
        where = "%s %s" % (RQ3_NAME, prefix)
        events = _int_value(_get(rq3, prefix + ".events",
                                 where=where + " events"),
                            where + " events")
        for suffix, kind in (("false_attack_rate_gated", "gated"),
                             ("false_attack_rate_ungated", "ungated")):
            positions.append(pos)
            labels.append("%s\n%s\n(n=%s)" % (disp, kind, format(events, ",")))
            values.append(_frac(
                _get(rq3, "%s.%s" % (prefix, suffix),
                     where="%s %s" % (where, suffix)),
                "%s %s" % (where, suffix),
            ))
            colours.append(far_colours[kind])
            pos += 1

    bars = ax.bar(positions, values, color=colours,
                  edgecolor="#000000", linewidth=0.5)
    _bar_labels(ax, [bars], fmt="{:.2f}")
    ax.axvline(gap_pos, color="#000000", linestyle=":", linewidth=1.0)
    ax.set_xticks(positions)
    ax.set_xticklabels(labels, fontsize=7.5, rotation=55, ha="right")
    ax.set_ylabel("Rate (0-1)")
    ax.set_title("(a) Slowread probe (ExpA) + natural FAR (ExpB0)", loc="left")
    ax.set_ylim(0.0, 1.15)
    _grid_y(ax)
    legend_handles = [
        Patch(facecolor=OKABE_ITO["orange"], edgecolor="#000000",
              label="Probe Wave0"),
        Patch(facecolor=OKABE_ITO["bluish_green"], edgecolor="#000000",
              label="Probe Wave2"),
        Patch(facecolor=far_colours["gated"], edgecolor="#000000",
              label="FAR gated"),
        Patch(facecolor=far_colours["ungated"], edgecolor="#000000",
              label="FAR ungated"),
    ]
    ax.legend(handles=legend_handles, frameon=False, loc="best", fontsize=7.5)

    # (b) ExpC circuit breaker: completion + probe, breaker off vs on.
    axb = axes[1]
    runs = [
        ("run1_no_breaker", "NoBreaker"),
        ("run2_breaker", "WithBreaker"),
    ]
    completions, probes = [], []
    for run_key, _disp in runs:
        comp_where = "%s exp7d2_c.%s.generator.completion_rate" % (
            RQ3_NAME, run_key)
        completions.append(_frac(
            _get(rq3, "exp7d2_c.%s.generator.completion_rate" % run_key,
                 where=comp_where),
            comp_where,
        ))
        probe_where = "%s exp7d2_c.%s.probe_success" % (RQ3_NAME, run_key)
        probes.append(_frac(
            _get(rq3, "exp7d2_c.%s.probe_success" % run_key,
                 where=probe_where),
            probe_where,
        ))
    xb = np.arange(len(runs))
    width_b = 0.38
    bars_c = axb.bar(
        xb - width_b / 2.0, completions, width=width_b, label="Completion",
        color=OKABE_ITO["blue"], edgecolor="#000000", linewidth=0.5,
    )
    bars_p = axb.bar(
        xb + width_b / 2.0, probes, width=width_b, label="Probe success",
        color=OKABE_ITO["bluish_green"], edgecolor="#000000", linewidth=0.5,
    )
    _bar_labels(axb, [bars_c, bars_p], fmt="{:.2f}")
    axb.set_xticks(xb)
    axb.set_xticklabels([disp for _, disp in runs])
    axb.set_ylabel("Rate (0-1)")
    axb.set_title("(b) ExpC circuit breaker (7D2-C)", loc="left")
    axb.set_ylim(0.0, 1.12)
    _grid_y(axb)
    axb.legend(frameon=False, loc="best")

    _save(fig, "fig5_rq3_zero_day_and_circuit_breaker")
    return [RQ3_NAME]


# --------------------------------------------------------------------------
# FIG6 -- eta/poison sweeps (golden FPR) + ExpD hot-swap timings
# --------------------------------------------------------------------------
def _sweep_x_values(sweep, config_key, where):
    raw = _get(sweep, "config.%s" % config_key, where=where)
    if not isinstance(raw, list) or not raw:
        raise KeyError("%s: expected a non-empty list, got %r" % (where, raw))
    return [_num(v, where) for v in raw]


def _sweep_golden_fpr(sweep, x_values, mode, where):
    table = _get(sweep, "table", where=where + " table")
    if not isinstance(table, dict):
        raise KeyError("%s: sweep table is not a mapping" % where)
    out = []
    for xv in x_values:
        entry = _table_entry(table, xv)
        row_where = "%s x=%g mode=%s" % (where, xv, mode)
        by_mode = _get(entry, mode, where=row_where)
        out.append(_frac(
            _get(by_mode, "final.golden_fpr", where=row_where),
            row_where + " final.golden_fpr",
        ))
    return out


def _plot_sweep(ax, sweep, x_key, bp_guarded_key, bp_unguarded_key,
                xlabel, title, where):
    xs = _sweep_x_values(sweep, x_key, where + " config." + x_key)
    guarded = _sweep_golden_fpr(sweep, xs, "guarded", where)
    unguarded = _sweep_golden_fpr(sweep, xs, "unguarded", where)
    ax.plot(xs, unguarded, marker="o", linewidth=1.6,
            color=OKABE_ITO["vermilion"], label="Unguarded")
    ax.plot(xs, guarded, marker="s", linewidth=1.6,
            color=OKABE_ITO["bluish_green"], label="Guarded")
    for xv, val in zip(xs, unguarded):
        ax.annotate("%.3f" % val, (xv, val),
                    textcoords="offset points", xytext=(0, 6),
                    ha="center", va="bottom", fontsize=7.5,
                    color=OKABE_ITO["vermilion"])
    for xv, val in zip(xs, guarded):
        ax.annotate("%.3f" % val, (xv, val),
                    textcoords="offset points", xytext=(0, 6),
                    ha="center", va="bottom", fontsize=7.5,
                    color=OKABE_ITO["bluish_green"])
    bp_guarded_raw = _get(sweep, bp_guarded_key,
                          where="%s %s" % (where, bp_guarded_key))
    bp_unguarded_raw = _get(sweep, bp_unguarded_key,
                            where="%s %s" % (where, bp_unguarded_key))
    bp_guarded_txt = _fmt_breaking(
        bp_guarded_raw, "%s %s" % (where, bp_guarded_key))
    bp_unguarded_txt = _fmt_breaking(
        bp_unguarded_raw, "%s %s" % (where, bp_unguarded_key))
    all_vals = guarded + unguarded
    top = max(all_vals) * 1.45 if all_vals and max(all_vals) > 0 else 1.0
    ax.set_ylim(0.0, top)
    if bp_guarded_raw is not None:
        ax.axvline(_num(bp_guarded_raw, where + " " + bp_guarded_key),
                   color=OKABE_ITO["bluish_green"], linestyle="--",
                   linewidth=1.2)
    if bp_unguarded_raw is not None:
        bp_x = _num(bp_unguarded_raw, where + " " + bp_unguarded_key)
        ax.axvline(bp_x, color=OKABE_ITO["vermilion"], linestyle="--",
                   linewidth=1.2)
    ax.text(
        0.02, 0.97,
        "breaking guarded: %s\nbreaking unguarded: %s"
        % (bp_guarded_txt, bp_unguarded_txt),
        transform=ax.transAxes, ha="left", va="top", fontsize=7.5,
    )
    ax.set_xlabel(xlabel)
    ax.set_ylabel("Final golden FPR")
    ax.set_title(title, loc="left")
    _grid_y(ax)
    ax.legend(frameon=False, loc="upper left",
              bbox_to_anchor=(0.02, 0.84))


def fig6_rq3_poisoning_and_hotswap(rq3):
    fig = plt.figure(figsize=(10.0, 7.0))
    gs = fig.add_gridspec(2, 2, height_ratios=[1.0, 0.9],
                          hspace=0.55, wspace=0.35)
    ax_eta = fig.add_subplot(gs[0, 0])
    ax_poison = fig.add_subplot(gs[0, 1])
    ax_hot = fig.add_subplot(gs[1, :])

    exp_b = _get(rq3, "exp7d2_b", where="%s exp7d2_b" % RQ3_NAME)
    eta_sweep = _get(exp_b, "eta_sweep", where="exp7d2_b.eta_sweep")
    poison_sweep = _get(exp_b, "poison_sweep", where="exp7d2_b.poison_sweep")
    _plot_sweep(
        ax_eta, eta_sweep, "etas",
        "breaking_point_guarded_eta", "breaking_point_unguarded_eta",
        "Label-flip rate eta", "(a1) Label-noise (eta) sweep",
        "%s exp7d2_b.eta_sweep" % RQ3_NAME,
    )
    _plot_sweep(
        ax_poison, poison_sweep, "fractions",
        "breaking_point_guarded_fraction",
        "breaking_point_unguarded_fraction",
        "Poison fraction", "(a2) Poison sweep",
        "%s exp7d2_b.poison_sweep" % RQ3_NAME,
    )

    # (b) ExpD hot-swap: shadow write per swap (bars) + atomic flip (twin).
    swaps = _get(rq3, "exp7d2_d.with_swaps.swaps",
                 where="%s exp7d2_d.with_swaps.swaps" % RQ3_NAME)
    if not isinstance(swaps, list) or not swaps:
        raise KeyError(
            "%s: exp7d2_d.with_swaps.swaps is not a non-empty list"
            % RQ3_NAME)
    shadows, atomics = [], []
    for i, swap in enumerate(swaps):
        where = "%s exp7d2_d.with_swaps.swaps[%d]" % (RQ3_NAME, i)
        if not isinstance(swap, dict):
            raise KeyError("%s: swap entry is not a mapping" % where)
        shadows.append(_num(
            _get(swap, "shadow_write_ms", where=where), where + " shadow"))
        atomics.append(_num(
            _get(swap, "atomic_flip_us", where=where), where + " atomic"))
    x = np.arange(len(swaps))
    bars = ax_hot.bar(
        x, shadows, color=OKABE_ITO["orange"], edgecolor="#000000",
        linewidth=0.5, label="Shadow write",
    )
    _bar_labels(ax_hot, [bars], fmt="{:.1f}")
    ax_hot.set_xticks(x)
    ax_hot.set_xticklabels([str(i + 1) for i in x])
    ax_hot.set_xlabel("Swap index (ExpD order)")
    ax_hot.set_ylabel("Shadow write (ms)")
    ax_hot.set_title(
        "(b) ExpD hot-swap per swap (n=%d)" % len(swaps), loc="left")
    ax_hot.set_ylim(0.0, max(shadows) * 1.22 if shadows else 1.0)
    _grid_y(ax_hot)
    axr = ax_hot.twinx()
    line, = axr.plot(
        x, atomics, color=OKABE_ITO["blue"], marker="D", linewidth=1.4,
        markersize=5, label="Atomic flip",
    )
    for xi, val in zip(x, atomics):
        axr.annotate(
            "%g" % val, (xi, val),
            textcoords="offset points", xytext=(8, 4),
            ha="left", va="bottom", fontsize=7.5, color=OKABE_ITO["blue"],
        )
    axr.set_ylabel("Atomic flip (us)")
    axr.set_ylim(0.0, max(atomics) * 1.45 if atomics and max(atomics) > 0 else 1.0)
    handles = [bars, line]
    ax_hot.legend(handles, [h.get_label() for h in handles],
                  frameon=False, loc="best")

    _save(fig, "fig6_rq3_poisoning_and_hotswap")
    return [RQ3_NAME]


# --------------------------------------------------------------------------
# FIG7 -- RQ4 kernel bench + effective latency + CPU isolation
# --------------------------------------------------------------------------
def fig7_rq4_kernel_and_isolation(rq4):
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 4.4))
    ax = axes[0]

    bench_models = [
        ("noop", "noop", OKABE_ITO["black"]),
        ("vanilla", "vanilla", OKABE_ITO["sky_blue"]),
        ("advtrain", "advtrain", OKABE_ITO["vermilion"]),
        ("og_fast_pure", "OG-Fast\npure=0", OKABE_ITO["blue"]),
        ("og_fast", "OG-Fast\naudit=31", OKABE_ITO["bluish_green"]),
        ("og_slow", "og_slow", OKABE_ITO["reddish_purple"]),
        ("egress_tc", "egress\nTC", OKABE_ITO["orange"]),
    ]
    medians, iqrs, colours = [], [], []
    for key, _disp, colour in bench_models:
        if key == "egress_tc":
            # Legacy single-object bench median only; egress IQR not
            # recorded in receipt; bar shown without error bar
            # (recorded absence, not imputed) -- see header docstring.
            where = ("%s bench.egress_tc_bench.attempts.0.json."
                     "kernel_duration_ns_per_pkt" % RQ4_NAME)
            medians.append(_num(
                _get(rq4,
                     "bench.egress_tc_bench.attempts.0.json."
                     "kernel_duration_ns_per_pkt",
                     where=where),
                where,
            ))
            iqrs.append(0.0)
        else:
            where = "%s bench.%s" % (RQ4_NAME, key)
            entry = _get(rq4, "bench.%s" % key, where=where)
            medians.append(_num_field(
                entry, ("kernel_median_ns",), (), where + " kernel_median_ns"))
            iqrs.append(_num_field(
                entry, ("kernel_iqr_ns",), (), where + " kernel_iqr_ns"))
        colours.append(colour)

    bench_x = list(range(len(bench_models)))
    bars = ax.bar(
        bench_x, medians,
        yerr=[v / 2.0 for v in iqrs], capsize=3,
        color=colours, edgecolor="#000000", linewidth=0.5,
    )
    for patch, value, iqr_val in zip(bars, medians, iqrs):
        ax.annotate(
            _fmt_ns(value),
            (patch.get_x() + patch.get_width() / 2.0, value + iqr_val / 2.0),
            textcoords="offset points", xytext=(0, 2),
            ha="center", va="bottom", fontsize=7.5,
        )

    # L_eff regime points past a visual gap (same ns axis).
    regime_specs = [
        ("http2", "http2", OKABE_ITO["blue"]),
        ("pcap_evaluated", "pcap", OKABE_ITO["orange"]),
        ("mixed_normal", "mixed", OKABE_ITO["vermilion"]),
    ]
    gap_pos = len(bench_models)
    regime_x = []
    regime_vals = []
    for offset, (key, disp, colour) in enumerate(regime_specs):
        where = "%s effective_latency.regimes.%s.L_eff_ns" % (RQ4_NAME, key)
        value = _num(
            _get(rq4, "effective_latency.regimes.%s.L_eff_ns" % key,
                 where=where),
            where,
        )
        px = gap_pos + 1 + offset
        regime_x.append(px)
        regime_vals.append(value)
        ax.scatter([px], [value], marker="D", s=60, color=colour,
                   edgecolor="#000000", linewidth=0.7, zorder=5)
        ax.annotate(
            "%s ns" % _fmt_ns(value), (px, value),
            textcoords="offset points", xytext=(0, 6),
            ha="center", va="bottom", fontsize=7.5,
        )
    ax.axvline(gap_pos, color="#000000", linestyle=":", linewidth=1.0)

    all_x = bench_x + [gap_pos] + regime_x
    ax.set_xticks(bench_x + regime_x)
    tick_labels = [disp for _, disp, _ in bench_models] + [
        "L_eff\n%s" % disp for _, disp, _ in regime_specs
    ]
    ax.set_xticklabels(tick_labels, rotation=30, ha="right", fontsize=7)
    ax.set_ylabel("Kernel latency (ns)")
    ax.set_title("(a) Kernel median (IQR) + L_eff regimes", loc="left")
    top_candidates = [m + q / 2.0 for m, q in zip(medians, iqrs)] + regime_vals
    ax.set_ylim(0.0, max(top_candidates) * 1.18 if top_candidates else 1.0)
    ax.set_xlim(min(all_x) - 0.6, max(all_x) + 0.6)
    _grid_y(ax)
    ax.text(
        0.99, 0.96, "error bars: median +/- IQR/2",
        transform=ax.transAxes, ha="right", va="top", fontsize=7,
    )

    # (b) CPU isolation: req/s bars + p95 bars on a twin axis.
    axb = axes[1]
    axr = axb.twinx()
    conditions = [
        ("idle", "idle"),
        ("isolated", "isolated\nCP 12-15"),
        ("colocated", "co-located\nCP 0-7"),
        ("unpinned", "unpinned\nCP 0-15"),
    ]
    throughputs, p95s = [], []
    for key, _disp in conditions:
        prefix = "cpu_isolation.conditions.%s" % key
        where = "%s %s" % (RQ4_NAME, prefix)
        throughputs.append(_num(
            _get(rq4, prefix + ".ab_requests_per_sec",
                 where=where + " ab_requests_per_sec"),
            where + " ab_requests_per_sec",
        ))
        p95s.append(_num(
            _get(rq4, prefix + ".p95_ms", where=where + " p95_ms"),
            where + " p95_ms",
        ))
    xb = np.arange(len(conditions))
    width_b = 0.38
    bars_a = axb.bar(
        xb - width_b / 2.0, throughputs, width=width_b,
        label="Requests/s", color=OKABE_ITO["blue"],
        edgecolor="#000000", linewidth=0.5,
    )
    bars_p = axr.bar(
        xb + width_b / 2.0, p95s, width=width_b, label="p95",
        color=OKABE_ITO["orange"], edgecolor="#000000", linewidth=0.5,
    )
    _bar_labels(axb, [bars_a], fmt="{:.0f}")
    _bar_labels(axr, [bars_p], fmt="{:.0f}")
    axb.set_xticks(xb)
    axb.set_xticklabels([disp for _, disp in conditions])
    axb.set_ylabel("Requests per second")
    axr.set_ylabel("p95 latency (ms)")
    axb.set_title("(b) CPU isolation: DP pinned 0-7", loc="left")
    axb.set_ylim(0.0, max(throughputs) * 1.35 if throughputs else 1.0)
    axr.set_ylim(0.0, max(p95s) * 1.35 if p95s else 1.0)
    _grid_y(axb)
    handles = [bars_a, bars_p]
    axb.legend(handles, [h.get_label() for h in handles],
               frameon=False, loc="best")

    _save(fig, "fig7_rq4_kernel_and_isolation")
    return [RQ4_NAME]


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    OUT.mkdir(parents=True, exist_ok=True)
    pcap = _load_receipt(PCAP_NAME)
    dataplane = _load_receipt(DATAPLANE_NAME)
    live = _load_receipt(LIVE_NAME)
    rq3 = _load_receipt(RQ3_NAME)
    rq4 = _load_receipt(RQ4_NAME)

    provenance = []
    provenance.append(("FIG1", "fig1_v2_architecture",
                       fig1_architecture()))
    provenance.append(("FIG2", "fig2_rq1_real_pcap",
                       fig2_rq1_real_pcap(pcap)))
    provenance.append(("FIG3", "fig3_active_teardown_and_flood",
                       fig3_active_teardown_and_flood(dataplane, live)))
    provenance.append(("FIG4", "fig4_whitebox_eot_and_modern_benign",
                       fig4_whitebox_eot_and_modern_benign(live)))
    provenance.append(("FIG5", "fig5_rq3_zero_day_and_circuit_breaker",
                       fig5_rq3_zero_day_and_circuit_breaker(rq3)))
    provenance.append(("FIG6", "fig6_rq3_poisoning_and_hotswap",
                       fig6_rq3_poisoning_and_hotswap(rq3)))
    provenance.append(("FIG7", "fig7_rq4_kernel_and_isolation",
                       fig7_rq4_kernel_and_isolation(rq4)))

    manifest_lines = []
    for fig_label, stem, files in provenance:
        listing = ", ".join(files) if files else "(none: architecture labels only)"
        pdf_path = OUT / ("%s.pdf" % stem)
        png_path = OUT / ("%s.png" % stem)
        manifest_lines.append(
            "%s %s <- %s ; %s.pdf %d bytes, %s.png %d bytes"
            % (
                fig_label,
                stem,
                listing,
                stem,
                pdf_path.stat().st_size,
                stem,
                png_path.stat().st_size,
            )
        )
    # Write bytes explicitly so the manifest is LF-terminated on any OS.
    MANIFEST_PATH.write_bytes(
        ("\n".join(manifest_lines) + "\n").encode("utf-8"))

    for fig_label, _stem, files in provenance:
        listing = ", ".join(files) if files else "(none: architecture labels only)"
        print("%s <- %s" % (fig_label, listing), flush=True)


if __name__ == "__main__":
    main()