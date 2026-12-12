#!/usr/bin/env bash
# OrthoGuard-XDP -- reproduction driver (Phase 6 artifact packaging).
#
# Usage:
#   bash scripts/reproduce_all.sh [--smoke|--full]
#
#   (no flag) / --smoke : fast path. Builds the data plane, runs the
#       Phase 5 continual-learning and Phase 4.5B trainer unit tests,
#       regenerates the paper figures from the receipts under
#       docs/receipts/, and verifies all 12 figure files
#       (fig{1..6}_*.{pdf,png}) exist and are non-empty.
#       Prints SMOKE_PASS on success.
#   --full : --smoke steps, then fetches the real PCAPs, then runs the
#       live suites in order: experiments/run_phase5_pcap_track.py,
#       experiments/run_phase6_rq4.py, experiments/run_phase5_rq3.py.
#       The live steps require root (they create and tear down the
#       og_att/og_mid/og_vic NetNS testbed themselves and attach XDP
#       in og_mid) and are long-running; see ARTIFACT.md for expected
#       durations. Prints FULL_DONE and the receipt paths on success.
#
# Failure handling: set -u only (no global -e). Every step checks its
# return code explicitly and exits 1 with a FAIL line on failure.
# Non-destructive: the only deletion anywhere in this script is the
# one performed internally by "make clean" (build outputs). This
# script installs nothing and modifies no version-control state.
#
# Environment scope (Rule 9): the recorded results come from WSL2
# with generic/SKB XDP on veth; no native-XDP or line-rate claim is
# made by this driver or by ARTIFACT.md.

set -u

MODE="smoke"
if [ "$#" -gt 1 ]; then
    echo "FAIL: expected at most one argument (--smoke or --full), got $#" >&2
    exit 1
fi
case "${1:-}" in
    "")
        MODE="smoke"
        ;;
    --smoke)
        MODE="smoke"
        ;;
    --full)
        MODE="full"
        ;;
    -h|--help)
        echo "Usage: bash scripts/reproduce_all.sh [--smoke|--full]"
        echo "  (no flag) or --smoke : build + unit tests + figure regeneration + figure check"
        echo "  --full               : smoke steps + PCAP fetch + live PCAP/RQ4/RQ3 suites (root required, long-running)"
        exit 0
        ;;
    *)
        echo "FAIL: unknown argument '${1}' (expected --smoke or --full)" >&2
        exit 1
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || { echo "FAIL: cannot cd to repo root: $REPO_ROOT" >&2; exit 1; }

echo "[reproduce] repo root: $REPO_ROOT"
echo "[reproduce] mode: $MODE"

# Project venv python when present (the recorded developer venv);
# otherwise fall back to python3 from PATH.
PYTHON_BIN="python3"
if [ -x "/home/usertiendat/.venvs/orthoguard/bin/python" ]; then
    PYTHON_BIN="/home/usertiendat/.venvs/orthoguard/bin/python"
fi
echo "[reproduce] python: $PYTHON_BIN"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

run_smoke() {
    echo "== smoke: make clean =="
    make clean
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "make clean failed rc=$_rc"

    echo "== smoke: make all =="
    make all
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "make all failed rc=$_rc"

    echo "== smoke: unit tests (test_phase5_continual --mode unit) =="
    "$PYTHON_BIN" control_plane/test_phase5_continual.py --mode unit
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "test_phase5_continual.py --mode unit failed rc=$_rc"

    echo "== smoke: unit tests (test_phase45b_trainer --mode unit) =="
    "$PYTHON_BIN" control_plane/test_phase45b_trainer.py --mode unit
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "test_phase45b_trainer.py --mode unit failed rc=$_rc"

    echo "== smoke: regenerate paper figures =="
    "$PYTHON_BIN" paper/generate_figures.py
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "paper/generate_figures.py failed rc=$_rc"

    echo "== smoke: verify 12 figure files exist and are non-empty =="
    _checked=0
    _missing=0
    for _fig in \
        "paper/figures/fig1_architecture.pdf" \
        "paper/figures/fig1_architecture.png" \
        "paper/figures/fig2_bench_offload.pdf" \
        "paper/figures/fig2_bench_offload.png" \
        "paper/figures/fig3_pcap_compound_cms.pdf" \
        "paper/figures/fig3_pcap_compound_cms.png" \
        "paper/figures/fig4_wave_adaptation.pdf" \
        "paper/figures/fig4_wave_adaptation.png" \
        "paper/figures/fig5_poison_eta.pdf" \
        "paper/figures/fig5_poison_eta.png" \
        "paper/figures/fig6_hotswap_cpu.pdf" \
        "paper/figures/fig6_hotswap_cpu.png"
    do
        _checked=$((_checked + 1))
        if [ ! -s "$_fig" ]; then
            echo "FAIL: missing or empty figure file: $_fig" >&2
            _missing=$((_missing + 1))
        fi
    done
    [ "$_missing" -eq 0 ] || fail "figure verification failed: $_missing of $_checked files missing/empty"
    echo "[smoke] verified $_checked/12 figure files present and non-empty"
    echo "SMOKE_PASS"
}

run_smoke

if [ "$MODE" = "full" ]; then
    echo "== full: fetch real PCAPs (scripts/fetch_real_pcaps.sh) =="
    bash scripts/fetch_real_pcaps.sh
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "fetch_real_pcaps.sh failed rc=$_rc"

    # The remaining steps are live NetNS/XDP runs; each experiment
    # orchestrator sets up and tears down its own testbed, so they
    # must be invoked as root.
    if [ "$(id -u)" -ne 0 ]; then
        echo "FAIL: --full live steps (experiments/run_phase5_pcap_track.py, experiments/run_phase6_rq4.py, experiments/run_phase5_rq3.py) require root (id -u != 0)." >&2
        echo "FAIL: re-run as root, e.g.: wsl -d Ubuntu-24.04 -u root -- bash -lc 'cd /mnt/c/OrthoGuard-XDP && bash scripts/reproduce_all.sh --full'" >&2
        exit 1
    fi

    echo "== full: Phase 5B PCAP track (expected duration ~10 minutes) =="
    "$PYTHON_BIN" experiments/run_phase5_pcap_track.py
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "run_phase5_pcap_track.py failed rc=$_rc"

    echo "== full: Phase 6 RQ4 (bench, effective latency, memory, CPU isolation) =="
    "$PYTHON_BIN" experiments/run_phase6_rq4.py
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "run_phase6_rq4.py failed rc=$_rc"

    echo "WARNING: run_phase5_rq3.py is the long step (expected duration ~1-2 hours including the Exp5B sweeps on the reference WSL2 machine). Let it run to completion; it tears down its testbed itself."
    echo "== full: Phase 5B RQ3 suite (Wave0/1/2, Exp5A/5B/5C; long-running) =="
    "$PYTHON_BIN" experiments/run_phase5_rq3.py
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "run_phase5_rq3.py failed rc=$_rc"

    echo "FULL_DONE"
    echo "[full] receipts written by the live suites:"
    echo "  docs/receipts/phase5b-pcap-track.json"
    echo "  docs/receipts/phase5b-pcap-summary.txt"
    echo "  docs/receipts/phase6-rq4-eval.json"
    echo "  docs/receipts/phase6-rq4-summary.txt"
    echo "  docs/receipts/phase5b-rq3-eval.json"
    echo "  docs/receipts/phase5b-rq3-summary.txt"
    echo "[full] PCAP provenance manifests (refreshed by scripts/fetch_real_pcaps.sh):"
    echo "  docs/receipts/phase4.5a-pcap-manifest.json"
    echo "  docs/receipts/phase4.5b-pcap-manifest.json"
    echo "[full] note: re-run 'bash scripts/reproduce_all.sh --smoke' (or paper/generate_figures.py) to refresh the figures from the new receipts."
fi
