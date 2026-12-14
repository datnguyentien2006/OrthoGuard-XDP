#!/usr/bin/env bash
# OrthoGuard-XDP -- reproduction driver (Phase 7F artifact, v2).
#
# Usage:
#   bash scripts/reproduce_all.sh [--smoke|--full]
#
#   (no flag) / --smoke : fast path. Builds the data plane, runs the
#       Phase 7C/7D-1/7D-2 unit tests, regenerates the seven v2 paper
#       figures from the receipts under docs/receipts/, verifies
#       all 14 figure files (fig{1..7}_*.{pdf,png}) exist and are
#       non-empty, then runs the phase7f cross-layer audit
#       (scripts/cross_layer_audit.py; must exit 0). Prints
#       SMOKE_PASS only after the audit passes.
#   --full : --smoke steps (including the phase7f cross-layer
#       audit), then a root check, then a PCAP provenance check
#       (sha256sum over each corpus file present under
#       datasets/real_pcaps/; absent files are recorded as SKIP,
#       not failed), then a printed note on rerunning the live
#       Phase 7F RQ4 suite manually. Prints FULL_DONE on success.
#       Root is required for --full.
#
# Failure handling: set -u only (no global -e). Every step checks its
# return code explicitly and exits 1 with a FAIL line on failure.
# Non-destructive: the only deletion anywhere in this script is the
# one performed internally by "make clean" (build outputs). This
# script installs nothing and modifies no version-control state.
#
# Environment scope (Rule 9): the recorded results come from WSL2
# with generic/SKB XDP on veth; no native-XDP or line-rate claim is
# made by this driver or by ARTIFACT.md. See ARTIFACT.md sections 5-7
# for the matching manual steps and the live-suite commands.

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
        echo "  (no flag) or --smoke : build + unit tests + figure regeneration + figure check + phase7f cross-layer audit"
        echo "  --full               : smoke steps + root check + PCAP sha256 provenance + RQ4 rerun note (root required; audit via smoke)"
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

# Project venv python when executable (the recorded developer venv);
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

    echo "== smoke: unit tests (test_phase7c_trainer --mode unit) =="
    "$PYTHON_BIN" control_plane/test_phase7c_trainer.py --mode unit
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "test_phase7c_trainer.py --mode unit failed rc=$_rc"

    echo "== smoke: unit tests (test_phase7d1_align --mode unit) =="
    "$PYTHON_BIN" control_plane/test_phase7d1_align.py --mode unit
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "test_phase7d1_align.py --mode unit failed rc=$_rc"

    echo "== smoke: unit tests (test_phase7d2_rq3 --mode unit) =="
    "$PYTHON_BIN" control_plane/test_phase7d2_rq3.py --mode unit
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "test_phase7d2_rq3.py --mode unit failed rc=$_rc"

    echo "== smoke: regenerate paper figures =="
    "$PYTHON_BIN" paper/generate_figures.py
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "paper/generate_figures.py failed rc=$_rc"

    echo "== smoke: verify 14 figure files exist and are non-empty =="
    _checked=0
    _missing=0
    for _fig in \
        "paper/figures/fig1_v2_architecture.pdf" \
        "paper/figures/fig1_v2_architecture.png" \
        "paper/figures/fig2_rq1_real_pcap.pdf" \
        "paper/figures/fig2_rq1_real_pcap.png" \
        "paper/figures/fig3_active_teardown_and_flood.pdf" \
        "paper/figures/fig3_active_teardown_and_flood.png" \
        "paper/figures/fig4_whitebox_eot_and_modern_benign.pdf" \
        "paper/figures/fig4_whitebox_eot_and_modern_benign.png" \
        "paper/figures/fig5_rq3_zero_day_and_circuit_breaker.pdf" \
        "paper/figures/fig5_rq3_zero_day_and_circuit_breaker.png" \
        "paper/figures/fig6_rq3_poisoning_and_hotswap.pdf" \
        "paper/figures/fig6_rq3_poisoning_and_hotswap.png" \
        "paper/figures/fig7_rq4_kernel_and_isolation.pdf" \
        "paper/figures/fig7_rq4_kernel_and_isolation.png"
    do
        _checked=$((_checked + 1))
        if [ ! -s "$_fig" ]; then
            echo "FAIL: missing or empty figure file: $_fig" >&2
            _missing=$((_missing + 1))
        fi
    done
    [ "$_missing" -eq 0 ] || fail "figure verification failed: $_missing of $_checked files missing/empty"
    echo "[smoke] verified $_checked/14 figure files present and non-empty"

    echo "== smoke: phase7f cross-layer audit =="
    "$PYTHON_BIN" scripts/cross_layer_audit.py
    _rc=$?
    [ "$_rc" -eq 0 ] || fail "scripts/cross_layer_audit.py failed rc=$_rc (phase7f cross-layer audit must exit 0)"

    echo "SMOKE_PASS"
}

run_smoke

if [ "$MODE" = "full" ]; then
    # Full-mode steps are root-gated by design (see ARTIFACT.md sec. 5.2).
    if [ "$(id -u)" -ne 0 ]; then
        echo "FAIL: --full requires root (id -u != 0)." >&2
        echo "FAIL: re-run as root, e.g.: wsl -d Ubuntu-24.04 -u root -- bash -lc 'cd /mnt/c/OrthoGuard-XDP && bash scripts/reproduce_all.sh --full'" >&2
        exit 1
    fi

    echo "== full: PCAP provenance (sha256sum over present corpus files) =="
    command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found on PATH (coreutils required)"
    _present=0
    _absent=0
    for _pcap in \
        "datasets/real_pcaps/ctu13_scen2_neris_20110811.pcap" \
        "datasets/real_pcaps/ctu13_scen3_rbot_20110812.pcap" \
        "datasets/real_pcaps/real_benign_ctu_normal.pcap" \
        "datasets/real_pcaps/real_benign_smallflows.pcap" \
        "datasets/real_pcaps/real_malware_ctu_botnet.pcap" \
        "datasets/real_pcaps/real_malware_ctu_tcp.pcap"
    do
        if [ -f "$_pcap" ]; then
            sha256sum "$_pcap"
            _rc=$?
            [ "$_rc" -eq 0 ] || fail "sha256sum failed rc=$_rc for $_pcap"
            _present=$((_present + 1))
        else
            echo "[full] SKIP (absent, recorded not failed): $_pcap"
            _absent=$((_absent + 1))
        fi
    done
    echo "[full] PCAP provenance recorded: $_present present, $_absent absent (compare digests with ARTIFACT.md sec. 4)"

    echo "NOTE: --full does not rerun the live Phase 7F RQ4 suite, because a rerun overwrites the final receipts."
    echo "NOTE: to rerun RQ4 live (root, testbed already up), run exactly:"
    echo "  \"$PYTHON_BIN\" experiments/run_phase7f_rq4.py"
    echo "NOTE: that writes docs/receipts/phase7f-rq4-eval.json and docs/receipts/phase7f-rq4-summary.txt;"
    echo "NOTE: afterwards re-run 'bash scripts/reproduce_all.sh --smoke' and then '--full' so figures/docs are rechecked (the phase7f cross-layer audit runs in both modes via the smoke path)."

    echo "FULL_DONE"
    echo "[full] receipts referenced by this mode:"
    echo "  docs/receipts/phase7d1-pcap-rq1.json"
    echo "  docs/receipts/phase7d1-live-align.json"
    echo "  docs/receipts/phase7d2-rq3-eval.json"
    echo "  docs/receipts/phase7f-rq4-eval.json"
    echo "  docs/receipts/phase7f-figures-manifest.txt"
    echo "  docs/receipts/phase7f-cross-layer-audit.json"
    echo "  docs/receipts/phase7f-cross-layer-audit.txt"
    echo "[full] note: re-run 'bash scripts/reproduce_all.sh --smoke' (or paper/generate_figures.py) to refresh the figures from the receipts."
fi
