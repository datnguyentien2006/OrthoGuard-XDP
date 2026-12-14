#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7D-2 RQ3 evaluator (Track B, Brief B6).

Run AFTER testbed/setup_testbed.sh (og_att/og_mid/og_vic up, nginx +
upload_sink + c2 backend up in og_vic) and after data-plane objects are
built (data_plane/og_loader, orthoguard_tier1.bpf.o,
orthoguard_tier2.bpf.o, orthoguard_egress_tc.bpf.o, c_og_eval).
This script NEVER runs setup itself; the testbed is assumed UP
(primary owns setup/teardown/run). Primary run (see orchestrator
summary for the exact command): timeout 2400s.

Receipt: docs/receipts/phase7d2-rq3-eval.json (top-level values are
dicts only) + phase7d2-rq3-eval-summary.txt; written on failure paths
too. Models: models/phase7d2/ (promoted tier1/tier2/calibration only
when ExpA ACCEPTs). Golden recaptured to the sealed
datasets/phase7d2_golden_v2.csv (sha256+counts recorded; never passed
to a trainer, calibrator, or wave pool in any section).

REUSE (import, not copy, except where noted): experiments/
run_phase7c_live_rq2.py loaded as a module via importlib
(main-guarded) -- capture_session, windows_for_split,
build_split_arrays, _find_capture_models, attach_host_capture,
attach_host_live, detach_host, verify_pins_gone, get_stats,
stats_deltas, dump_delta, loader_cap/loader_set_config,
start_bg/wait_bg/stop_bg/cleanup_all_bg, run_capture,
_live_benign_window, _live_attack_window, _probe_argv, _curl8443,
_tls_c2_argv, _multi_argv, _agent_summary/_probe_summary/
_parse_output_json/_parse_json_maybe/_read_text_file, _ss_sampler/
wait_ss_low, _resolve_binary/_run_binary/_write_flows_csv/
_select_parity, helpers (_as_int/_as_dict/_tail/_trim_obj/
_jsonable/_sha256_file/_cap_rec/_flow_tuple/_expert_from_key/
_dump_key/_row_int), SEEDS/STATS_DELTA_KEYS/BENIGN_SUBGROUPS_LIVE.
experiments/run_phase7d1_align.py patterns mirrored (not imported):
_override_kernel_expert_ids (kernel expert_id column override),
_attach_og knobs-from-trainer attach, dump_flows table variant,
timeout-safe _mimicry_worker_fixed (included below as a worker mode,
copied pattern; 7D2 sections do not launch it). Phase-5
(run_phase5_rq3.py) patterns are reused ONLY for the eta-sweep /
poison wave-loop STRUCTURE (seeded flip builder, sequential waves,
orchestrator pool caps, wave-10 metrics, breaking-point tables),
the hot-swap argv shape, and the keepalive-agent pattern; none of
its legacy attach/label code is reused.

LOGS: rq2._log_path is patched here so every
run_capture/start_bg subprocess log lands at
/tmp/og_testbed/phase7d2_*.log (concise prints only). Known
filename caveat from reused rq2 code (not subprocess logs):
capture_session writes cap CSVs named
phase7c_live_cap_<wid>.csv and vendor telemetry/agent JSONs
under /tmp/og_testbed with phase7c_live_ prefixes; those paths
are recorded verbatim in the receipt.

KEY DECISIONS (read at authoring time, recorded in the receipt):
- Learner flow keys: ContinualLearner._norm_flow_key truncates every
  key to a 5-tuple of scalars, so a nested (window_id, 5-tuple)
  instance key would collapse. Instance keys are therefore passed
  flattened as ("<window_id>|<src_ip>", src_port, dst_ip, dst_port,
  proto) -- logically exactly the (window_id, tuple) instance, in
  the only form the learner constructor preserves. True
  (window_id, tuple) instance disjointness is additionally asserted
  on the capture splits via seed_hygiene (7D1 pattern).
- replay_val carve: TRAIN attack rows are split flow-grouped
  (same (window,tuple) instance always on one side) by
  sha256("<train_seed>|<window_id>|<tuple>") % 100 < 20; benign TRAIN
  rows all stay in replay_train. NOT from EVAL.
- ExpA learner update_wave runs via the B3 learner CLI subprocess
  (taskset -c 12-15, control_plane/continual_learner.py retrain
  --replay-val-csv/--cal-clean-csv, child_pid/child_cpu_affinity
  recorded from inside the child). The incumbent wave0 trainer is
  constructed in-process from models/phase7d1_live CSVs via
  ortho_trainer load_tier1_nodes/load_tier2_nodes for parity and
  baseline evaluation; the CLI retrains its candidate from the
  replay rows (it accepts no incumbent weights -- documented, not
  hidden). An in-process ContinualLearner over the same 4 sets is
  also constructed to assert disjointness before the subprocess.
- Wave1 adaptive C2: attack_engine/live_feedback_attacker.py DOES
  support https-c2 transport (verified: --transport {raw-tls,
  https-c2}, --port, --sni in build_parser), so it is used directly
  (--transport https-c2 --port 8443 --budget B2) rather than the
  attack_tls_c2 surrogate.
- NDR triage feed for :8443: the attacker tools print no ephemeral
  client ports (verified attack_tls_c2/live_feedback result keys),
  so the simulated OOB feed entries are built from the distinct
  (src_ip, src_port) tuples of ringbuf events with dst_port==8443 in
  the Wave1 window, label 1, confidence 0.9, delay 0,
  action_policy SOFT_RATE_LIMIT. Documented as simulated OOB.
- ExpB sweeps run IN-PROCESS (ContinualLearner.update_wave per
  wave) with Phase-5-style bounded caps (replay cap 3000 seeded,
  cal cap 2000 seeded, wave pool 1000) so 18 sequences x 10 waves
  stay inside the primary 2400s budget; ExpA uses the full sets.
  Poison mimicry rows are sampled from TRAIN+CAL benign rows (NOT
  golden -- golden is sealed and never fit anywhere in 7D2).
- ExpC staging: og-hot-swap stages AND flips in one command
  (verified in data_plane/og_loader.c og_cmd_og_hot_swap), so the
  bad bank is already active when staged in Run1; the t=3s
  og-flip-bank 1 there is the recorded idempotent no-op. Run2 flips
  back to the intact safe bank0 first, so its t=3s og-flip-bank 1
  is the real flip. og-load-models (stage without flip, verified
  in og_loader.c) is recorded as the alternative not taken.

PIPELINE
FOUNDATION: wave0 = models/phase7d1_live OG-Bidir. rq2 capture
machinery for TRAIN/CAL/GOLDEN/EVAL (registry seeds; kernel
expert_id override per 7D1 when present). Learner sets:
replay_train=TRAIN minus replay_val carve, replay_val=carved TRAIN
attacks, cal_clean=CAL (all), golden_canary=GOLDEN (sealed).
A. Zero-day hardening (ExpA): wave0 slowread check; Wave1
slowread+live-feedback https-c2 capture labelled by
OutcomeOracle (tailer + NDR, gated); guarded learner CLI; on
ACCEPT hot-swap (shadow=1-active, pace-us 50) + 5s circuit-breaker
burn-in on clean curl traffic; Wave2 verify (slowread probe,
https-c2 with dump-attributed :8443 RST delta, slowloris, RUDY,
benign suite). Parity (c_og_eval, 1000 EVAL vectors) for wave0 and
for the Wave1 candidate/export.
B. Oracle noise (ExpB): B0 benign windows (flash/chaos/severe
chaos) gated vs ungated false-attack rates; B1 eta sweep offline;
B2 poison sweep offline. Breaking point (per mode): first
eta/fraction whose final golden overall FPR > 0.05 or zeroday
(slowread) recall < 0.5.
C. Circuit breaker live (ExpC): bad tier1 (root UNCERTAIN) + bad
tier2 (+100 leaves) banks; Run1 no breaker vs Run2 with
RuntimeCircuitBreaker rollback to safe bank0.
D. Swap continuity (ExpD): 10 keepalive sockets + benign load +
http2/SSE curls under 5 hot-swaps (pace-us 50) vs a no-swap
baseline of the same duration.

Exit 0 iff: captures complete AND learner disjointness passes AND
parity 0 mismatches (wave0 and wave1) AND ExpA Wave2 slowread
probe_success >= 0.8 AND Wave2 :8443 dump-attributed RST == 0 AND
ExpC breaker trip+rollback verified AND ExpD keepalive >= 9/10.
All other metrics are recorded, not gated. Every subprocess
timeout-bounded, output -> /tmp/og_testbed/phase7d2_*.log; finally
detach + pins-gone verification. Rule 9: WSL2 veth/NetNS generic
SKB XDP+TC on veth_vic; no native/line-rate claim. Authoring-time
check: py_compile only (this script is never executed by its
author).
"""

import argparse
import csv
import hashlib
import importlib.util
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = Path(__file__).resolve()
sys.path.insert(0, str(REPO / "control_plane"))
import circuit_breaker as cbk  # noqa: E402
import continual_learner as cl  # noqa: E402
import ortho_trainer as ot  # noqa: E402

MODEL_DIR = REPO / "models" / "phase7d2"
WAVE0_DIR = REPO / "models" / "phase7d1_live"
WAVE0_T1 = WAVE0_DIR / "og_bidir_tier1.csv"
WAVE0_T2 = WAVE0_DIR / "og_bidir_tier2.csv"
WAVE0_CAL = WAVE0_DIR / "calibration.json"
GOLDEN_CSV = REPO / "datasets" / "phase7d2_golden_v2.csv"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7d2-rq3-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7d2-rq3-eval-summary.txt"
LOG_DIR = Path("/tmp/og_testbed")
WORK_DIR = LOG_DIR / "phase7d2_work"
FORENSIC_PATH = "/tmp/og_testbed/nginx/access.log"
RULE9_DISCLAIMER = ("Environment disclaimer (Rule 9): results were obtained "
                    "under WSL2 using veth/NetNS with generic SKB-mode XDP+TC on veth_vic "
                    "in og_vic; no line-rate or native-XDP claim is made.")
PROBE_CRITERION_MIN = 0.8
WAVE0_PROBE_EXPECT_MAX = 0.20
SWEEP_WAVES = 10
ETA_VALUES = (0.0, 0.05, 0.10, 0.15, 0.20)
POISON_FRACTIONS = (0.10, 0.25, 0.40, 0.60)
SWEEP_POOL_CAP = 1000
SWEEP_REPLAY_CAP = 3000
SWEEP_CAL_CAP = 2000
LEARNER_SEED = 42
TASKSET = ["taskset", "-c", "12-15"]
_STATE = {"active_bank": 0, "attached": None, "model_kind": None}


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rq2 = _load_module("og_phase7c_live_rq2_7d2",
                   REPO / "experiments" / "run_phase7c_live_rq2.py")
PY = rq2.PY
LOADER = rq2.LOADER
T1_OBJ = rq2.T1_OBJ
T2_OBJ = rq2.T2_OBJ
EG_OBJ = rq2.EG_OBJ
PIN_DIR = rq2.PIN_DIR
VIC = rq2.VIC
ATT = rq2.ATT
VIC_IF = rq2.VIC_IF
ATT_IP = rq2.ATT_IP
ATT_IP2 = rq2.ATT_IP2
VIC_IP = rq2.VIC_IP
SEEDS = rq2.SEEDS
sh = rq2.sh
vt = rq2.vt


def _phase7d2_log_path(tag):
    rq2.LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(tag or "cmd"))[:80]
    return rq2.LOG_DIR / ("phase7d2_%s.log" % safe)


def dump_flows_7d2(tag, table="flow"):
    """rq2 dump_flows variant: --table parameter + phase7d2 prefix."""
    rq2.LOG_DIR.mkdir(parents=True, exist_ok=True)
    out_path = str(rq2.LOG_DIR / ("phase7d2_dump_%s.csv" % tag))
    argv = [str(LOADER), "og-dump-flows", PIN_DIR, out_path,
            "--table", str(table)]
    cap = rq2.run_capture(argv, timeout=60, log_tag="dump-%s" % tag)
    rows, header = [], []
    p = Path(out_path)
    if cap["rc"] == 0 and p.exists():
        with p.open(newline="", encoding="utf-8", errors="replace") as fh:
            rdr = csv.DictReader(fh)
            header = rdr.fieldnames or []
            for r in rdr:
                rows.append(dict(r))
    rec = {"path": out_path, "argv": argv, "rc": cap["rc"],
           "timeout": cap["timeout"], "table": str(table),
           "header": header, "row_count": int(len(rows)),
           "stderr_tail": rq2._tail(cap["stderr"], 800)}
    return rec, rows


# Point reused rq2 internals at phase7d2 logs/dumps.
rq2._log_path = _phase7d2_log_path
rq2.dump_flows = dump_flows_7d2


def _as_int(v, default=0):
    return rq2._as_int(v, default)


def _as_dict(v):
    return v if isinstance(v, dict) else {}


def _rate(num, den):
    den = float(den or 0)
    return (float(num) / den) if den > 0 else 0.0


def _fixture_sha(path):
    p = Path(path)
    return rq2._sha256_file(p) if p.is_file() else None


def _safe_detach(tag):
    try:
        rec = rq2.detach_host(tag=tag)
    except Exception as exc:
        return {"detach_error": "%s: %s" % (type(exc).__name__, exc)}
    _STATE["attached"] = None
    return rec


# ------------------------------------------------------------- calibration

def _cal_norm(src):
    """Normalize any calibration shape to {min_pkts, thr, sticky, other}.

    Accepts the phase7d1_live calibration.json ({"bidir": {...}, ...}),
    the learner export shape ({"bidir": {...subset...}}), a bare subset
    dict, or None (defaults min_pkts 4 / thr 0 / sticky 30 / other 10).
    """
    d = src if isinstance(src, dict) else {}
    if isinstance(d.get("bidir"), dict):
        d = d["bidir"]
    elif isinstance(d.get("models"), dict) and isinstance(
            d["models"].get("og_bidir"), dict):
        d = d["models"]["og_bidir"]

    def _pick(*names, default=0):
        for n in names:
            if d.get(n) is not None:
                return d.get(n)
        return default

    return {
        "min_pkts": _as_int(_pick("min_pkts_to_eval", "min_pkts",
                                  default=4), 4) or 4,
        "thr": _as_int(_pick("tier2_vote_threshold", "threshold",
                             "tier2_threshold", default=0), 0),
        "sticky": _as_int(_pick("sticky_weight", "sticky_weight_x10",
                                default=30), 30) or 30,
        "other": _as_int(_pick("other_weight", default=10), 10) or 10,
        "raw": {k: d.get(k) for k in sorted(d.keys())} if d else {},
    }


def _load_cal_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _trainer_from_csvs(tier1_csv, tier2_csv, cal_src):
    """OrthoGuardTrainer shell loaded from exported CSVs (no fit).

    predict_cascade/evaluate only need tier1_nodes + tier2_by_expert +
    min_pkts_to_eval_/tier2_threshold_/sticky_weight_/other_weight_, all
    set here from ot.load_tier1_nodes/load_tier2_nodes + calibration.
    """
    cn = _cal_norm(cal_src)
    trainer = ot.OrthoGuardTrainer(bidir=True)
    trainer.tier1_nodes = ot.load_tier1_nodes(str(tier1_csv))
    trainer.tier2_by_expert = ot.load_tier2_nodes(str(tier2_csv))
    trainer.min_pkts_to_eval_ = int(cn["min_pkts"])
    trainer.tier2_threshold_ = int(cn["thr"])
    trainer.sticky_weight_ = int(cn["sticky"])
    trainer.other_weight_ = int(cn["other"])
    trainer.sticky_weight = int(cn["sticky"])
    trainer.other_weight = int(cn["other"])
    raw = dict(cn["raw"])
    raw.setdefault("min_pkts_to_eval", int(cn["min_pkts"]))
    raw.setdefault("tier2_vote_threshold", int(cn["thr"]))
    raw.setdefault("sticky_weight_x10", int(cn["sticky"]))
    raw.setdefault("sticky_weight", int(cn["sticky"]))
    raw.setdefault("other_weight", int(cn["other"]))
    trainer.calibration_ = raw
    trainer.stats_ = {
        "tier1_nodes": int(len(trainer.tier1_nodes)),
        "expert_nodes": [int(len(trainer.tier2_by_expert.get(e, [])))
                         for e in range(3)],
        "source": "csv_load_no_fit",
    }
    return trainer


# ------------------------------------------------------------------- attach

def _attach_wave(label, tier1_csv, tier2_csv, cal_src):
    """7D1 _attach_og pattern: knobs from the model's calibration,
    rq2 attach_host_live (enforce 1, ringbuf 1, tcp-action 2,
    tls-action 3 on :8443, soft-rl 20/10, audit-mask 31)."""
    cn = _cal_norm(cal_src)
    pre = _safe_detach("pre-detach-attach-%s" % label)
    rec = rq2.attach_host_live(label, str(tier1_csv), str(tier2_csv),
                               int(cn["min_pkts"]), int(cn["thr"]),
                               int(cn["sticky"]), int(cn["other"]))
    rec["pre_detach"] = pre
    rec["kind"] = "og_attach_host"
    rec["model_kind"] = str(label)
    rec.update({"thr": int(cn["thr"]), "sticky": int(cn["sticky"]),
                "other": int(cn["other"]),
                "min_pkts": int(cn["min_pkts"])})
    if rec.get("ok"):
        _STATE["active_bank"] = 0
        _STATE["attached"] = "og"
        _STATE["model_kind"] = str(label)
    return rec


def _hot_swap(shadow_bank, tier1_csv, tier2_csv, thr, sticky, other,
              salt, pace_us=50):
    """og-hot-swap: stage into the shadow bank AND flip (verified in
    og_loader.c). Flags: --shadow-bank/--tier1/--tier2/--tier2-thr/
    --sticky-weight/--other-weight/--new-salt/--pace-us. Success JSON:
    old_bank, new_bank, shadow_write_ms, atomic_flip_us."""
    cmd = [str(LOADER), "og-hot-swap", PIN_DIR,
           "--shadow-bank", str(int(shadow_bank)),
           "--tier1", str(tier1_csv), "--tier2", str(tier2_csv),
           "--tier2-thr", str(int(thr)),
           "--sticky-weight", str(int(sticky)),
           "--other-weight", str(int(other)),
           "--new-salt", str(int(salt)),
           "--pace-us", str(int(pace_us))]
    cap = rq2.run_capture(cmd, timeout=180, log_tag="hot-swap")
    try:
        parsed = rq2.parse_json_lastline(cap["stdout"])
    except Exception as exc:
        parsed = {"_parse_error": str(exc)}
    rec = {"rc": cap["rc"], "timeout": cap["timeout"], "cmd": cmd,
           "log": cap.get("log"), "parsed": parsed,
           "shadow_bank_requested": int(shadow_bank),
           "shadow_write_ms": parsed.get("shadow_write_ms"),
           "atomic_flip_us": parsed.get("atomic_flip_us"),
           "new_bank": parsed.get("new_bank"),
           "old_bank": parsed.get("old_bank"),
           "stdout_tail": rq2._tail(cap["stdout"], 800),
           "stderr_tail": rq2._tail(cap["stderr"], 1200)}
    if cap["rc"] == 0 and parsed.get("new_bank") is not None:
        _STATE["active_bank"] = int(parsed["new_bank"])
    return rec


def _flip_bank(bank, thr=None, sticky=None, other=None):
    """og-flip-bank <pin> --bank N (idempotent; JSON new_bank/
    active_bank_idx/flipped verified in og_loader.c)."""
    cmd = [str(LOADER), "og-flip-bank", PIN_DIR,
           "--bank", str(int(bank))]
    if thr is not None:
        cmd += ["--tier2-thr", str(int(thr))]
    if sticky is not None:
        cmd += ["--sticky-weight", str(int(sticky))]
    if other is not None:
        cmd += ["--other-weight", str(int(other))]
    cap = rq2.run_capture(cmd, timeout=60, log_tag="flip-bank")
    try:
        parsed = rq2.parse_json_lastline(cap["stdout"])
    except Exception as exc:
        parsed = {"_parse_error": str(exc)}
    rec = {"rc": cap["rc"], "timeout": cap["timeout"], "cmd": cmd,
           "log": cap.get("log"), "parsed": parsed,
           "bank_requested": int(bank),
           "new_bank": parsed.get("new_bank",
                                  parsed.get("active_bank_idx")),
           "flipped": parsed.get("flipped"),
           "stdout_tail": rq2._tail(cap["stdout"], 600),
           "stderr_tail": rq2._tail(cap["stderr"], 1000)}
    if cap["rc"] == 0:
        nb = parsed.get("new_bank", parsed.get("active_bank_idx"))
        if nb is not None:
            _STATE["active_bank"] = int(nb)
    return rec


def _load_models_bank(bank, tier1_csv, tier2_csv, pace_us=50):
    """og-load-models: stage a bank WITHOUT flipping (verified in
    og_loader.c: active bank deliberately not flipped). Recorded as
    the alternative staging path; ExpC uses og-hot-swap per brief."""
    cmd = [str(LOADER), "og-load-models", PIN_DIR,
           "--bank", str(int(bank)),
           "--tier1", str(tier1_csv), "--tier2", str(tier2_csv),
           "--pace-us", str(int(pace_us))]
    cap = rq2.run_capture(cmd, timeout=180, log_tag="load-models")
    try:
        parsed = rq2.parse_json_lastline(cap["stdout"])
    except Exception as exc:
        parsed = {"_parse_error": str(exc)}
    return {"rc": cap["rc"], "timeout": cap["timeout"], "cmd": cmd,
            "log": cap.get("log"), "parsed": parsed,
            "stderr_tail": rq2._tail(cap["stderr"], 1000)}


def _dump_8443_rst(before_rows, after_rows):
    """Dump-attributed :8443 RST delta (ExpA Wave2 c2 gate).

    For every after-row with dst_port==8443, delta = teardown_rst_sent
    (after) - teardown_rst_sent (before, same rq2 dump key; 0 if the
    key is new). attributed_rst_sum sums the positive deltas only;
    flows that expired between dumps contribute nothing (documented
    in the method string). Global og-stats rst_injected is recorded
    separately and is NOT used for this attribution.
    """
    before_map = {}
    for r in before_rows or []:
        before_map[rq2._dump_key(r)] = rq2._row_int(
            r, "teardown_rst_sent", 0)
    total = 0
    hits = []
    for r in after_rows or []:
        if rq2._row_int(r, "dst_port", -1) != 8443:
            continue
        key = rq2._dump_key(r)
        rst_after = rq2._row_int(r, "teardown_rst_sent", 0)
        rst_before = int(before_map.get(key, 0))
        delta = int(rst_after) - int(rst_before)
        if delta > 0:
            total += int(delta)
            hits.append({"key": [str(x) for x in key],
                         "teardown_rst_sent_after": int(rst_after),
                         "teardown_rst_sent_before": int(rst_before),
                         "delta": int(delta)})
    return {"attributed_rst_sum": int(total),
            "attributed_rst_flows": int(len(hits)),
            "sample_hits": hits[:20],
            "dst8443_rows_after": int(sum(
                1 for r in (after_rows or [])
                if rq2._row_int(r, "dst_port", -1) == 8443)),
            "method": ("sum over dst_port==8443 dump rows of "
                       "max(0, teardown_rst_sent_after - "
                       "teardown_rst_sent_before_same_key); new keys "
                       "count their full teardown_rst_sent; expired "
                       "flows contribute 0")}


def _sse_curl_7d2(tag):
    """7D1 _sse_curl pattern: frames = 'data:' lines, --max-time 6."""
    argv = ["curl", "-sk", "--max-time", "6", "-N",
            "http://%s:8080/sse?events=4" % VIC_IP]
    cap = rq2.run_capture(argv, ns=ATT, timeout=20,
                          log_tag="sse-curl-%s" % tag)
    body = cap["stdout"] or ""
    lines = [ln for ln in body.splitlines() if ln.strip()]
    frames = int(sum(1 for ln in lines if ln.lstrip().startswith("data:")))
    return {"stage": tag, "argv": cap["argv"], "rc": cap["rc"],
            "timeout": cap["timeout"], "frames_data_lines": int(frames),
            "frames_gt0": bool(frames > 0), "body_bytes": int(len(body)),
            "line_count": int(len(lines)),
            "stdout_tail": rq2._tail(body, 600),
            "stderr_tail": rq2._tail(cap["stderr"], 600)}


def _h2_curl(tag):
    """One bounded http2-prior-knowledge curl to :8080 /api/small."""
    argv = ["curl", "-sk", "--http2-prior-knowledge", "--max-time", "5",
            "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
            "http://%s:8080/api/small" % VIC_IP]
    cap = rq2.run_capture(argv, ns=ATT, timeout=12,
                          log_tag="h2-curl-%s" % tag)
    parts = (cap["stdout"] or "").strip().split()
    return {"stage": tag, "argv": cap["argv"], "rc": cap["rc"],
            "timeout": cap["timeout"],
            "http_code": parts[0] if parts else None,
            "ok200": bool(cap["rc"] == 0 and parts and parts[0] == "200"),
            "stderr_tail": rq2._tail(cap["stderr"], 400)}


def _start_periodic_curls(label, duration_s):
    """Daemon thread: alternating h2 curl / SSE curl / :8443 curl.

    Bounded by its own deadline (duration_s + 10s hard cap) and by a
    stop event; every curl is itself timeout-bounded via run_capture.
    Returns (stop_event, thread, results_list)."""
    stop_evt = threading.Event()
    results = []
    deadline = time.monotonic() + float(duration_s) + 10.0

    def _loop():
        n = 0
        while not stop_evt.is_set() and time.monotonic() < deadline:
            n += 1
            t0 = time.monotonic()
            if n % 3 == 2:
                results.append(dict(_sse_curl_7d2(
                    "%s_%d" % (label, n)), kind="sse",
                    t_offset_s=round(float(t0 - _t_start[0]), 3)))
            elif n % 4 == 0:
                c = rq2._curl8443("%s_%d" % (label, n))
                results.append(dict(c, kind="curl8443",
                                    t_offset_s=round(
                                        float(t0 - _t_start[0]), 3)))
            else:
                results.append(dict(_h2_curl("%s_%d" % (label, n)),
                                    kind="http2",
                                    t_offset_s=round(
                                        float(t0 - _t_start[0]), 3)))
            stop_evt.wait(0.5)

    _t_start = [time.monotonic()]
    thread = threading.Thread(target=_loop, name="periodic-%s" % label,
                              daemon=True)
    thread.start()
    return stop_evt, thread, results


def _stop_periodic(stop_evt, thread, timeout=12.0):
    stop_evt.set()
    thread.join(timeout=float(timeout))
    return {"joined": bool(not thread.is_alive())}


def _slowread_argv():
    return ["slowhttptest", "-X", "-c", "150", "-x", "50", "-l", "20",
            "-u", "http://%s:8080/assets/large.bin" % VIC_IP]


def _slowread_probe_window(label, duration=20.0):
    """rq2 _live_attack_window pattern for slowread -X + probe."""
    wid = "7d2_%s" % label
    drain = rq2.wait_ss_low(15.0)
    stats_before, _sb = rq2.get_stats()
    dump_b_rec, dump_b_rows = dump_flows_7d2(wid + "_before")
    probe_out = LOG_DIR / ("phase7d2_probe_%s.json" % wid)
    try:
        probe_out.unlink()
    except OSError:
        pass
    ss_stop = threading.Event()
    ss_samples = []
    ss_thread = threading.Thread(target=rq2._ss_sampler,
                                 args=(ss_stop, ss_samples), daemon=True)
    ss_thread.start()
    probe_h = rq2.start_bg(rq2._probe_argv(duration + 3.0, probe_out),
                           ns=ATT, tag="probe-" + wid)
    atk_h = rq2.start_bg(_slowread_argv(), ns=ATT, tag="atk-" + wid)
    atk_wait = rq2.wait_bg(atk_h, timeout=duration + 70.0)
    probe_wait = rq2.wait_bg(probe_h, timeout=duration + 45.0)
    ss_stop.set()
    ss_thread.join(timeout=5)
    time.sleep(0.5)
    stats_after, _sa = rq2.get_stats()
    dump_a_rec, dump_a_rows = dump_flows_7d2(wid + "_after")
    clean_ss = [c for c in ss_samples if c >= 0]
    probe = rq2._parse_output_json(str(probe_out),
                                   rq2._read_text_file(probe_h["log_out"]))
    psum = rq2._probe_summary(probe)
    sd = rq2.stats_deltas(stats_before, stats_after)
    return {"window_id": wid, "attack": "slowread", "argv": _slowread_argv(),
            "ss_drain": drain, "attack_wait": atk_wait,
            "probe_wait": probe_wait, "probe": psum,
            "probe_success": psum.get("probe_success_http200"),
            "stats_delta": sd,
            "rst_delta": sd.get("active_teardown_rst_injected"),
            "dump_before": {k: dump_b_rec[k]
                            for k in ("rc", "row_count", "path")},
            "dump_after": {k: dump_a_rec[k]
                           for k in ("rc", "row_count", "path")},
            "dump_delta": dump_flows_delta(dump_b_rows, dump_a_rows),
            "ss": {"samples": ss_samples[:60],
                   "active_max": max(clean_ss) if clean_ss else None}}


def dump_flows_delta(before_rows, after_rows):
    return rq2.dump_delta(before_rows, after_rows)


# --------------------------------------------------------------- captures

def _override_kernel_expert_ids(split_arrays, rows):
    """7D1 _override_kernel_expert_ids mirror: kernel expert_id column
    from og-read-ringbuf rows when present and in 0..2, else the
    sha256(family|tuple)[:8] % 3 fallback already filled by
    rq2.build_split_arrays. Rows align 1:1 with the arrays."""
    experts = np.asarray(split_arrays["expert_ids"]).copy()
    n_kernel = 0
    n_fallback = 0
    for i, r in enumerate(rows or []):
        raw = r.get("expert_id") if isinstance(r, dict) else None
        ok = False
        if raw is not None and str(raw).strip() != "":
            try:
                v = int(float(raw))
                if 0 <= v <= 2:
                    experts[i] = int(v)
                    ok = True
            except (TypeError, ValueError):
                ok = False
        if ok:
            n_kernel += 1
        else:
            n_fallback += 1
    split_arrays["expert_ids"] = experts
    split_arrays["expert_id_source"] = {
        "kernel_expert_id_rows": int(n_kernel),
        "sha_fallback_rows": int(n_fallback),
        "method": ("row.get('expert_id') from og-read-ringbuf --out-csv when "
                   "present and in 0..2, else sha256(family|src|sport|dst|dport|proto)[:8] % 3"),
    }
    return split_arrays


def _save_golden_7d2(golden_rows):
    """Sealed golden CSV (datasets/phase7d2_golden_v2.csv), 7D1 mirror."""
    GOLDEN_CSV.parent.mkdir(parents=True, exist_ok=True)
    header = list(ot.FEATURE_NAMES) + ["label", "family", "subgroup",
                                       "window_id", "src_ip", "src_port",
                                       "dst_ip", "dst_port", "proto",
                                       "expert_id"]
    n_kernel = 0
    with open(GOLDEN_CSV, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        for r in golden_rows:
            tup = rq2._flow_tuple(r)
            raw = r.get("expert_id") if isinstance(r, dict) else None
            exp = None
            if raw is not None and str(raw).strip() != "":
                try:
                    v = int(float(raw))
                    if 0 <= v <= 2:
                        exp = int(v)
                        n_kernel += 1
                except (TypeError, ValueError):
                    exp = None
            if exp is None:
                exp = rq2._expert_from_key(str(r.get("_family", "")), tup)
            row = [_as_int(r.get("feat_%d" % j, 0)) for j in range(18)]
            row += [_as_int(r.get("_y", 0)), str(r.get("_family", "")),
                    str(r.get("_subgroup", "")), str(r.get("_window_id", "")),
                    tup[0], tup[1], tup[2], tup[3], tup[4], exp]
            w.writerow(row)
    return {"path": str(GOLDEN_CSV), "exists": bool(GOLDEN_CSV.is_file()),
            "sha256": _fixture_sha(GOLDEN_CSV),
            "rows": int(len(golden_rows)),
            "kernel_expert_id_rows": int(n_kernel),
            "sha_fallback_rows": int(len(golden_rows) - n_kernel),
            "unique_flow_tuples": int(
                len({rq2._flow_tuple(r) for r in golden_rows})),
            "note": ("sealed; never used in training/calibration/"
                     "canary-fitting/wave pools (learner golden_canary "
                     "uses a learner-format CSV derived from these rows)")}


def _capture_models_7d2():
    """Wave0 (phase7d1_live OG-Bidir) as capture emitter when present,
    else the rq2 phase5b throwaway inventory (7D1 pattern)."""
    inv = {"wave0": {"tier1": str(WAVE0_T1),
                     "tier1_exists": bool(WAVE0_T1.is_file()),
                     "tier2": str(WAVE0_T2),
                     "tier2_exists": bool(WAVE0_T2.is_file())}}
    if WAVE0_T1.is_file() and WAVE0_T2.is_file():
        return {"chosen": "phase7d1_wave0", "tier1": str(WAVE0_T1),
                "tier2": str(WAVE0_T2), "inventory": inv}
    fb = rq2._find_capture_models()
    inv["phase5b_fallback"] = fb
    return {"chosen": fb.get("chosen"), "tier1": fb.get("tier1"),
            "tier2": fb.get("tier2"), "inventory": inv}


def run_captures_7d2(receipt, collected):
    """FOUNDATION captures: rq2 capture_session/windows_for_split/
    build_split_arrays for TRAIN/CAL/GOLDEN/EVAL (7D1 loop mirror:
    rq2.run_captures would overwrite the sealed 7C golden path)."""
    cap_models = _capture_models_7d2()
    section = {"capture_models": cap_models, "windows": {}, "splits": {},
               "method": ("ringbuf --out-csv horizon snapshots in capture "
                          "mode (enforce=0 capture_horizons=1 min_pkts=5, "
                          "rq2 attach_host_capture); labels = window "
                          "ground truth; rq2 capture_session per window"),
               "chaos_seed_note": ("live_multi_benign --noise has no "
                                   "separate seed arg; chaos windows use "
                                   "the split seed (canonical chaos seed "
                                   "recorded in SEEDS)"),
               "golden_note": ("golden written to "
                               "datasets/phase7d2_golden_v2.csv, sealed")}
    receipt["foundation"]["capture"] = section
    if not cap_models["chosen"]:
        section["status"] = "blocked_missing_capture_models"
        section["complete"] = False
        print("phase7d2-rq3: BLOCKED capture models missing", flush=True)
        return False, {}
    section["attach"] = rq2.attach_host_capture(cap_models["tier1"],
                                                cap_models["tier2"])
    if not section["attach"].get("ok"):
        section["status"] = "blocked_attach_failed"
        section["complete"] = False
        print("phase7d2-rq3: BLOCKED capture attach failed", flush=True)
        return False, {}
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    all_ok = True
    total_windows = 0
    for split in ("train", "cal", "golden", "eval"):
        for win in rq2.windows_for_split(split):
            total_windows += 1
            try:
                rec = rq2.capture_session(win, collected)
            except Exception as exc:
                rec = {"window_id": win["window_id"], "split": split,
                       "error": "%s: %s" % (type(exc).__name__, exc),
                       "ok": False}
                print("phase7d2-rq3: capture %s EXC %s"
                      % (win["window_id"], rec["error"]), flush=True)
            section["windows"][win["window_id"]] = rec
            all_ok = bool(all_ok and rec.get("ok"))
            time.sleep(2.0)
    splits = {}
    for split in ("train", "cal", "golden", "eval"):
        arr = rq2.build_split_arrays(collected, split)
        arr = _override_kernel_expert_ids(arr, collected.get(split, []) or [])
        splits[split] = arr
        section["splits"][split] = {
            k: v for k, v in arr.items()
            if k not in ("X", "y", "expert_ids", "families", "subgroups",
                         "flow_keys", "window_ids")}
    key_sets = {s: set(splits[s]["flow_keys"]) for s in splits}
    overlaps = {}
    names = list(key_sets.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            overlaps["%s/%s" % (names[i], names[j])] = int(
                len(key_sets[names[i]] & key_sets[names[j]]))
    section["split_key_overlaps"] = overlaps

    def _instance_keys(split_name):
        return [(w, t) for (w, t) in zip(splits[split_name]["window_ids"],
                                         splits[split_name]["flow_keys"])]

    section["disjoint_key_semantics"] = (
        "flow instances keyed by (capture window_id, 5-tuple); raw "
        "5-tuple overlaps in split_key_overlaps are ephemeral port "
        "reuse across separate capture windows, not instance leakage")
    disjoint_pass = False
    disjoint_error = None
    try:
        rq2.REGISTRY.assert_distinct_seeds()
        sh.assert_disjoint_flow_splits(_instance_keys("train"),
                                       _instance_keys("cal"),
                                       _instance_keys("golden"),
                                       _instance_keys("eval"))
        disjoint_pass = True
    except Exception as exc:
        disjoint_error = "%s: %s" % (type(exc).__name__, exc)
    section["disjoint"] = {"pass": bool(disjoint_pass),
                           "error": disjoint_error, "seeds": dict(SEEDS)}
    golden_rec = _save_golden_7d2(collected.get("golden", []) or [])
    section["golden_csv"] = golden_rec
    receipt["foundation"]["golden"] = {"csv": golden_rec}
    classes_ok = all(splits[s]["n_benign_rows"] > 0
                     and splits[s]["n_attack_rows"] > 0
                     for s in ("train", "cal", "eval"))
    section["windows_total"] = int(total_windows)
    section["windows_ok"] = int(sum(1 for r in section["windows"].values()
                                    if r.get("ok")))
    section["complete"] = bool(all_ok and classes_ok)
    section["status"] = "complete" if section["complete"] else "incomplete"
    section["detach_after_capture"] = _safe_detach("detach-after-capture")
    print("phase7d2-rq3: captures complete=%s disjoint=%s overlaps=%s"
          % (section["complete"], disjoint_pass, overlaps), flush=True)
    return bool(section["complete"]), splits


# ------------------------------------------------------------ learner rows

def _learner_instance_key(window_id, tup):
    """(window_id, tuple) instance flattened to the 5 scalars the
    learner _norm_flow_key preserves (see module docstring)."""
    src, sport, dst, dport, proto = (list(tup) + ["", 0, "", 0, 0])[:5]
    return ("%s|%s" % (window_id, src), _as_int(sport),
            str(dst), _as_int(dport), _as_int(proto))


def _empty_rows_own():
    return {"X": np.empty((0, 18), dtype=np.int64),
            "y": np.empty((0,), dtype=np.int64), "families": [],
            "expert_ids": np.empty((0,), dtype=np.int64), "flow_keys": []}


def _copy_rows_own(rows):
    rows = rows or {}
    X = np.asarray(rows.get("X"), dtype=np.int64)
    X = X.reshape(-1, 18).copy() if X.size else np.empty((0, 18),
                                                         dtype=np.int64)
    y = np.asarray(rows.get("y"), dtype=np.int64).reshape(-1).copy()
    n = int(len(y))
    fams = (list(rows.get("families") or []) + [""] * n)[:n]
    exp = rows.get("expert_ids")
    experts = (np.zeros((n,), dtype=np.int64) if exp is None else
               np.asarray(exp, dtype=np.int64).reshape(-1).copy())
    experts = np.resize(experts, n)
    keys = list(rows.get("flow_keys") or [])
    flow_keys = []
    for i in range(n):
        if i < len(keys):
            k = keys[i]
            try:
                seq = list(k)
                seq = (seq + ["", 0, "", 0, 0])[:5]
                flow_keys.append((str(seq[0]), _as_int(seq[1]),
                                  str(seq[2]), _as_int(seq[3]),
                                  _as_int(seq[4])))
            except Exception:
                flow_keys.append(("", i, "", 0, 0))
        else:
            flow_keys.append(("", i, "", 0, 0))
    return {"X": X, "y": y, "families": [str(f) for f in fams],
            "expert_ids": experts, "flow_keys": flow_keys}


def _subset_rows_own(rows, idxs):
    rows = _copy_rows_own(rows)
    idx = [int(i) for i in idxs]
    if not idx:
        return _empty_rows_own()
    return {"X": rows["X"][idx], "y": rows["y"][idx],
            "families": [rows["families"][i] for i in idx],
            "expert_ids": rows["expert_ids"][idx],
            "flow_keys": [rows["flow_keys"][i] for i in idx]}


def _concat_rows_own(parts):
    parts = [_copy_rows_own(p) for p in (parts or []) if p is not None]
    if not parts:
        return _empty_rows_own()
    return {"X": np.concatenate([p["X"] for p in parts], axis=0),
            "y": np.concatenate([p["y"] for p in parts], axis=0),
            "families": [f for p in parts for f in p["families"]],
            "expert_ids": np.concatenate([p["expert_ids"] for p in parts],
                                         axis=0),
            "flow_keys": [k for p in parts for k in p["flow_keys"]]}


def _rows_counts(rows):
    rows = _copy_rows_own(rows)
    per_family = {}
    for f in rows["families"]:
        per_family[str(f)] = per_family.get(str(f), 0) + 1
    return {"total": int(len(rows["y"])),
            "benign": int((rows["y"] == 0).sum()),
            "attack": int((rows["y"] == 1).sum()),
            "per_family": {k: int(v) for k, v in sorted(per_family.items())}}


def _sample_rows(rows, cap, seed):
    rows = _copy_rows_own(rows)
    n = int(len(rows["y"]))
    if n <= int(cap):
        return rows
    rng = np.random.default_rng(int(seed))
    idx = sorted(rng.choice(n, size=int(cap), replace=False).tolist())
    return _subset_rows_own(rows, idx)


def _rows_from_arr(arr, idxs):
    idx = [int(i) for i in idxs]
    if not idx:
        return _empty_rows_own()
    return {"X": np.asarray(arr["X"])[idx].astype(np.int64),
            "y": np.asarray(arr["y"])[idx].astype(np.int64),
            "families": [str(arr["families"][i]) for i in idx],
            "expert_ids": np.asarray(arr["expert_ids"])[idx].astype(np.int64),
            "flow_keys": [_learner_instance_key(arr["window_ids"][i],
                                                arr["flow_keys"][i])
                          for i in idx]}


def _carve_replay_val(train_arr):
    """Deterministic flow-grouped 80/20 carve of TRAIN attacks.

    Attack row goes to replay_val iff
    sha256("<train_seed>|<window_id>|<tuple>") % 100 < 20 (same
    instance always lands on the same side: horizon rows of one flow
    cannot leak across the carve). Benign rows stay in replay_train.
    """
    seed = int(SEEDS["train"])
    train_idx, val_idx = [], []
    for i in range(int(len(train_arr["y"]))):
        if int(train_arr["y"][i]) == 1:
            material = "%d|%s|%s" % (int(seed), train_arr["window_ids"][i],
                                     tuple(train_arr["flow_keys"][i]))
            digest = hashlib.sha256(material.encode("utf-8")).digest()
            if int.from_bytes(digest[:8], "big") % 100 < 20:
                val_idx.append(int(i))
                continue
        train_idx.append(int(i))
    rec = {"method": ("attack rows: sha256(f'{train_seed}|{window_id}|"
                      "{tuple}')[:8] % 100 < 20 -> replay_val (flow-"
                      "grouped, ~20%); benign rows all -> replay_train"),
           "seed": int(seed), "train_rows": int(len(train_idx)),
           "val_rows": int(len(val_idx)),
           "val_attack_rows": int(sum(1 for i in val_idx
                                       if int(train_arr["y"][i]) == 1))}
    return train_idx, val_idx, rec


def _write_learner_csv(path, rows):
    rows = _copy_rows_own(rows)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    cl.write_rows_csv(str(p), rows["X"], rows["y"], rows["families"],
                      rows["expert_ids"], rows["flow_keys"])
    return {"path": str(p), "exists": bool(p.is_file()),
            "sha256": _fixture_sha(p), "rows": int(len(rows["y"]))}


def _build_learner_sets(splits, wave0_trainer):
    """4-set learner rows + in-process disjoint assert + baseline eval."""
    train_arr = splits["train"]
    train_idx, val_idx, carve_rec = _carve_replay_val(train_arr)
    replay_train = _rows_from_arr(train_arr, train_idx)
    replay_val = _rows_from_arr(train_arr, val_idx)
    cal_clean = _rows_from_arr(splits["cal"],
                               range(int(len(splits["cal"]["y"]))))
    golden_canary = _rows_from_arr(splits["golden"],
                                   range(int(len(splits["golden"]["y"]))))
    sets = {"replay_train": replay_train, "replay_val": replay_val,
            "cal_clean": cal_clean, "golden_canary": golden_canary}
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    csv_recs = {}
    for name, rows in sets.items():
        csv_recs[name] = _write_learner_csv(WORK_DIR / ("set_%s.csv" % name),
                                            rows)
        csv_recs[name]["counts"] = _rows_counts(rows)
    rec = {"carve": carve_rec, "counts": {k: _rows_counts(v)
                                          for k, v in sets.items()},
           "csv_format": ("learner ROW_FIELDS via continual_learner."
                          "write_rows_csv; golden_canary.csv here is "
                          "learner-format derived from the sealed "
                          "GOLDEN rows (the sealed CSV header is not "
                          "the learner CLI format)"),
           "csv": csv_recs,
           "flow_key_semantics": ("flattened (window_id|src, sport, "
                                  "dst, dport, proto) instances; see "
                                  "module docstring"),
           "disjoint": {"pass": False, "error": None}}
    learner = None
    try:
        learner = cl.ContinualLearner(
            replay_train=_copy_rows_own(replay_train),
            replay_val=_copy_rows_own(replay_val),
            cal_clean=_copy_rows_own(cal_clean),
            golden_canary=_copy_rows_own(golden_canary),
            seed=LEARNER_SEED)
        rec["disjoint"]["pass"] = True
        rec["disjoint"]["constructor"] = (
            "ContinualLearner(replay_train, replay_val, cal_clean, "
            "golden_canary) 4-set assert passed")
        rec["fingerprints"] = {
            k: [int(v[0]), str(v[1])]
            for k, v in learner._immutable_fingerprints.items()}
        if wave0_trainer is not None:
            try:
                rec["wave0_baseline_eval"] = rq2._jsonable(
                    learner.evaluate(wave0_trainer))
                rec["wave0_verify_baseline"] = rq2._jsonable(
                    learner.verify_baseline())
            except Exception as exc:
                rec["wave0_baseline_error"] = "%s: %s" % (
                    type(exc).__name__, exc)
    except Exception as exc:
        rec["disjoint"]["error"] = "%s: %s" % (type(exc).__name__, exc)
        print("phase7d2-rq3: learner disjoint constructor FAILED %s"
              % rec["disjoint"]["error"], flush=True)
    return sets, rec, learner


# ------------------------------------------------------------------- parity

def _parity_og(label, tier1_csv, tier2_csv, trainer, cal_src, eval_arr):
    """Single-OG parity vs c_og_eval on first-1000 evaluated EVAL rows
    (rq2 parity_checks OG loop, one model)."""
    cn = _cal_norm(cal_src)
    shared = int(cn["min_pkts"])
    X = np.asarray(eval_arr["X"])
    experts = np.asarray(eval_arr["expert_ids"])
    sel, sel_source = rq2._select_parity(X, shared)
    prec = {"label": str(label), "tier1": str(tier1_csv),
            "tier2": str(tier2_csv), "vectors": int(len(sel)),
            "vectors_source": sel_source, "compared": 0, "mismatches": 0,
            "cascade_final_mismatches": 0, "first_mismatch": None,
            "rc": None, "pass": False,
            "calibration": {"min_pkts": int(cn["min_pkts"]),
                            "thr": int(cn["thr"]),
                            "sticky": int(cn["sticky"]),
                            "other": int(cn["other"])}}
    c_og = rq2._resolve_binary("c_og_eval")
    prec["binary"] = str(c_og)
    prec["binary_exists"] = bool(c_og.is_file())
    if not c_og.is_file() or not sel:
        prec["mismatches"] = int(len(sel)) if sel else 1
        prec["cascade_final_mismatches"] = int(prec["mismatches"])
        prec["first_mismatch"] = {"error": "c_og_eval missing/unusable"}
        return prec
    flows_csv = LOG_DIR / ("phase7d2_parity_flows_%s.csv" % label)
    out_csv = LOG_DIR / ("phase7d2_parity_out_%s.csv" % label)
    rq2._write_flows_csv(flows_csv, X[sel], experts[sel])
    flags = ["--sticky-weight", str(int(cn["sticky"])),
             "--other-weight", str(int(cn["other"])),
             "--tier2-threshold", str(int(cn["thr"]))]
    rc, _out, err, logp = rq2._run_binary(
        c_og, [tier1_csv, tier2_csv, str(flows_csv), str(out_csv)] + flags,
        "og-" + str(label))
    prec["rc"] = rc
    prec["flags"] = flags
    prec["log"] = logp
    prec["stderr_tail"] = rq2._tail(err, 1200)
    c_rows = []
    if rc == 0 and out_csv.is_file():
        with open(out_csv, newline="", encoding="utf-8",
                  errors="replace") as fh:
            for row in csv.DictReader(fh):
                c_rows.append((int(row["tier1_class"]),
                               int(row["tier2_class"]),
                               int(row["weighted_score"]),
                               int(row["disagreement_flag"])))
    if rc != 0 or len(c_rows) != len(sel):
        prec["mismatches"] = int(max(1, abs(len(c_rows) - len(sel))))
        prec["cascade_final_mismatches"] = int(prec["mismatches"])
        prec["first_mismatch"] = {"rc": rc, "c_rows": int(len(c_rows)),
                                  "expected": int(len(sel))}
        return prec
    mism = final_mism = 0
    for pos, idx in enumerate(sel):
        feat, exp_id = X[idx], int(experts[idx])
        exp_t1 = int(ot.eval_tier1_nodes(trainer.tier1_nodes, feat))
        soft = ot.eval_tier2_all(trainer.tier2_by_expert, feat, exp_id,
                                 int(cn["sticky"]), int(cn["other"]),
                                 int(cn["thr"]))
        exp = (exp_t1, int(soft["is_attack"]), int(soft["norm_score"]),
               int(soft["disagreement_flag"]))
        if c_rows[pos] != exp:
            mism += 1
            if prec["first_mismatch"] is None:
                prec["first_mismatch"] = {"index": int(idx),
                                          "expert_id": exp_id,
                                          "expected": list(exp),
                                          "got": list(c_rows[pos])}
        py_final = int(trainer.predict_cascade(feat, exp_id)[1])
        t1c, t2c = c_rows[pos][0], c_rows[pos][1]
        c_final = 0 if (int(feat[ot.IDX_WIN_PKTS]) < shared
                        or t1c == 0) else (1 if t1c == 1 else int(t2c))
        if c_final != py_final:
            final_mism += 1
    prec["compared"] = int(len(sel))
    prec["mismatches"] = int(mism)
    prec["cascade_final_mismatches"] = int(final_mism)
    prec["pass"] = bool(rc == 0 and mism == 0 and final_mism == 0)
    print("phase7d2-rq3: parity %s compared=%d mismatches=%d pass=%s"
          % (label, prec["compared"], mism, prec["pass"]), flush=True)
    return prec


# ------------------------------------------------------- wave1 label capture

def _event_features(ev):
    ev = _as_dict(ev)
    feats = ev.get("features")
    if isinstance(feats, (list, tuple)) and len(feats) >= 18:
        return [_as_int(v) for v in feats[:18]]
    return [_as_int(ev.get("feat_%d" % j, 0)) for j in range(18)]


def _events_to_rows(events, labels, window_id):
    """Non-abstain oracle-labelled events -> learner rows (7D1/phase5
    pattern adapted: family by dst_port 8443, kernel expert override)."""
    X, y, fams, exps, keys = [], [], [], [], []
    n_kernel = 0
    n_fallback = 0
    for i, ev in enumerate(events or []):
        if i >= len(labels):
            break
        lab = _as_dict(labels[i]).get("label")
        if lab is None or lab == "ABSTAIN":
            continue
        ev = _as_dict(ev)
        label = int(lab)
        dst_port = _as_int(ev.get("dst_port", ev.get("server_port", 0)))
        tup = (str(ev.get("src_ip", "")), _as_int(ev.get("src_port", 0)),
               str(ev.get("dst_ip", "")), dst_port,
               _as_int(ev.get("proto", 0)))
        if label == 1:
            fam = "tls_c2_zd" if dst_port == 8443 else "slow_zd"
        else:
            fam = "benign_normal"
        raw_exp = ev.get("expert_id")
        exp = None
        if raw_exp is not None and str(raw_exp).strip() != "":
            try:
                v = int(float(raw_exp))
                if 0 <= v <= 2:
                    exp = int(v)
            except (TypeError, ValueError):
                exp = None
        if exp is None:
            exp = rq2._expert_from_key(fam, tup)
            n_fallback += 1
        else:
            n_kernel += 1
        X.append(_event_features(ev))
        y.append(label)
        fams.append(fam)
        exps.append(int(exp))
        keys.append(_learner_instance_key(window_id, tup))
    rows = {"X": np.asarray(X, dtype=np.int64).reshape(-1, 18),
            "y": np.asarray(y, dtype=np.int64), "families": fams,
            "expert_ids": np.asarray(exps, dtype=np.int64),
            "flow_keys": keys}
    return rows, {"kernel_expert_id_rows": int(n_kernel),
                  "sha_fallback_rows": int(n_fallback)}


def _build_ndr_feed(events):
    """Simulated OOB NDR triage feed: distinct :8443 client tuples from
    the Wave1 ringbuf events -> label-1 entries, delay 0 (documented
    in the module docstring; attacker JSONs carry no client ports)."""
    seen = {}
    for ev in events or []:
        ev = _as_dict(ev)
        if _as_int(ev.get("dst_port", ev.get("server_port", 0))) != 8443:
            continue
        src = str(ev.get("src_ip", ""))
        sport = _as_int(ev.get("src_port", 0))
        if src and sport:
            seen[(src, sport)] = {"src_ip": src, "src_port": int(sport),
                                   "label": 1, "confidence": 0.9,
                                   "delay": 0,
                                   "action_policy": "SOFT_RATE_LIMIT"}
    feed = [seen[k] for k in sorted(seen.keys())]
    return feed


def _feedback_c2_argv(out_json):
    """live_feedback_attacker https-c2 (verified CLI: --transport
    https-c2, --port, --sni, --budget, --candidates, --count)."""
    return [PY, str(REPO / "attack_engine" / "live_feedback_attacker.py"),
            "--budget", "B2", "--duration", "12", "--probe-duration", "1",
            "--candidates", "3", "--target", VIC_IP, "--port", "8443",
            "--transport", "https-c2", "--sni", "c2.victim.local",
            "--source-ip", ATT_IP, "--seed", str(int(SEEDS["eval"])),
            "--count", "2", "--output", str(out_json)]


def _wave1_capture_and_label():
    """Wave1: slowread -X (20s) + live-feedback https-c2 concurrent,
    wave0 already attached enforce+ringbuf by the caller. Ringbuf
    CSV consumer + VictimTelemetrySampler (rq2) + ForensicLogTailer;
    labels via OutcomeOracle gated with the simulated NDR feed."""
    t_cap0 = time.monotonic()
    rec = {"window_id": "wave1_slowread_c2", "duration_s": 20.0}
    tailer = vt.ForensicLogTailer(FORENSIC_PATH)
    try:
        tailer.start_at_eof()
    except Exception as exc:
        rec["tailer_start_error"] = "%s: %s" % (type(exc).__name__, exc)
    rec["ringbuf_density_config"] = rq2.loader_set_config(
        ["--ringbuf", "1", "--cooldown-ms", "1000", "--rate", "1000",
         "--burst", "200"], log_tag="wave1-ringbuf-density")
    cap_csv = LOG_DIR / "phase7d2_wave1_cap.csv"
    try:
        cap_csv.unlink()
    except OSError:
        pass
    out_fh = open(_phase7d2_log_path("wave1-ringbuf.out"), "w",
                  encoding="utf-8", errors="replace")
    err_fh = open(_phase7d2_log_path("wave1-ringbuf.err"), "w",
                  encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        [str(LOADER), "og-read-ringbuf", PIN_DIR, "--duration", "35",
         "--out-csv", str(cap_csv)],
        stdout=out_fh, stderr=err_fh, text=True)
    time.sleep(0.5)
    sampler = None
    sampler_error = None
    events = []
    cons_timeout = False
    try:
        try:
            sampler = rq2._start_sampler("7d2_wave1")
        except Exception as exc:
            sampler_error = "%s: %s" % (type(exc).__name__, exc)
        stats_before, _sb = rq2.get_stats()
        dump_b_rec, dump_b_rows = dump_flows_7d2("wave1_before")
        c2_out = LOG_DIR / "phase7d2_agent_wave1_c2.json"
        try:
            c2_out.unlink()
        except OSError:
            pass
        slow_h = rq2.start_bg(_slowread_argv(), ns=ATT,
                              tag="wave1-slowread")
        c2_h = rq2.start_bg(_feedback_c2_argv(c2_out), ns=ATT,
                            tag="wave1-feedback-c2")
        rec["slowread_argv"] = slow_h["cmd"]
        rec["feedback_c2_argv"] = c2_h["cmd"]
        rec["feedback_choice"] = ("live_feedback_attacker --transport "
                                  "https-c2 --port 8443 --budget B2 "
                                  "(CLI verified to support https-c2; "
                                  "attack_tls_c2 surrogate not needed)")
        rec["slowread_wait"] = rq2.wait_bg(slow_h, timeout=120)
        rec["feedback_wait"] = rq2.wait_bg(c2_h, timeout=150)
        rec["feedback_result"] = rq2._agent_summary(
            rq2._parse_output_json(str(c2_out),
                                   rq2._read_text_file(c2_h["log_out"])))
        rec["feedback_result_raw"] = rq2._trim_obj(
            rq2._parse_output_json(str(c2_out),
                                   rq2._read_text_file(c2_h["log_out"])))
        rec["sampler_summary"] = {}
        if sampler is not None:
            try:
                rec["sampler_summary"] = rq2._stop_sampler(sampler)
            except Exception as exc:
                rec["sampler_summary"] = {"stop_error": "%s: %s" % (
                    type(exc).__name__, exc)}
            sampler = None
        stats_after, _sa = rq2.get_stats()
        dump_a_rec, dump_a_rows = dump_flows_7d2("wave1_after")
        rec["stats_delta"] = rq2.stats_deltas(stats_before, stats_after)
        rec["dump_delta"] = dump_flows_delta(dump_b_rows, dump_a_rows)
        rec["dump_8443_rst"] = _dump_8443_rst(dump_b_rows, dump_a_rows)
    finally:
        if sampler is not None:
            try:
                rq2._stop_sampler(sampler)
            except Exception:
                pass
        try:
            proc.communicate(timeout=140)
        except subprocess.TimeoutExpired:
            cons_timeout = True
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.communicate(timeout=10)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.communicate(timeout=10)
                except Exception:
                    pass
        for fh in (out_fh, err_fh):
            try:
                fh.close()
            except Exception:
                pass
    header = []
    if cap_csv.exists():
        with cap_csv.open(newline="", encoding="utf-8",
                          errors="replace") as fh:
            rdr = csv.DictReader(fh)
            header = rdr.fieldnames or []
            for r in rdr:
                events.append(dict(r))
    rec["consumer"] = {"rc": proc.returncode, "timeout": bool(cons_timeout),
                       "cap_csv": str(cap_csv), "rows": int(len(events)),
                       "header": header,
                       "features18_verified": bool(all(
                           ("feat_%d" % j) in header for j in range(18))),
                       "log_out": str(_phase7d2_log_path(
                           "wave1-ringbuf.out")),
                       "sampler_start_error": sampler_error}
    # Drain nginx forensic lines for still-open slowread conns
    # (408/499 emitted on timeout/client-close after attack end).
    time.sleep(15.0)
    try:
        tailer.poll()
        time.sleep(2.0)
        tailer.poll()
    except Exception:
        pass
    ndr_feed = _build_ndr_feed(events)
    rec["ndr_feed"] = {"entries": int(len(ndr_feed)),
                       "sample": ndr_feed[:10],
                       "method": ("simulated OOB feed: distinct "
                                  "(src_ip,src_port) of dst_port==8443 "
                                  "ringbuf events in this window -> "
                                  "label 1, confidence 0.9, delay 0, "
                                  "SOFT_RATE_LIMIT (attacker tools "
                                  "print no ephemeral client ports)")}
    oracle = vt.OutcomeOracle.label_events(events, tailer, ndr_feed,
                                            confidence_gating=True,
                                            seed=42)
    labels = list(oracle.get("labels") or [])
    counts = _as_dict(oracle.get("counts"))
    new_rows, exp_src = _events_to_rows(events, labels,
                                        "wave1_slowread_c2")
    zd_idx = [i for i in range(len(new_rows["y"]))
              if int(new_rows["y"][i]) == 1
              and new_rows["families"][i] == "slow_zd"]
    zeroday_rows = _subset_rows_own(new_rows, zd_idx)
    telemetry_ms = float((time.monotonic() - t_cap0) * 1000.0)
    try:
        rec["tailer_window_deltas"] = rq2._jsonable(tailer.window_deltas())
        rec["tailer_snapshot_keys"] = int(len(tailer.snapshot()))
        rec["tailer_malformed"] = int(tailer.malformed_count)
    except Exception as exc:
        rec["tailer_error"] = "%s: %s" % (type(exc).__name__, exc)
    rec.update({"events": int(len(events)),
                "oracle_counts": counts,
                "oracle_noise_flips": oracle.get("noise_flips"),
                "oracle_noise_eta": oracle.get("noise_eta"),
                "new_labeled_rows": _rows_counts(new_rows),
                "new_rows_expert_source": exp_src,
                "zeroday_slowread_attack_rows": int(len(zeroday_rows["y"])),
                "telemetry_ms": float(telemetry_ms),
                "telemetry_ms_definition": ("wall from ringbuf consumer "
                                            "start to oracle labelling "
                                            "done (capture+label)")})
    print("phase7d2-rq3: wave1 events=%d counts=%s new_rows=%d zeroday=%d"
          % (len(events), counts, len(new_rows["y"]),
             len(zeroday_rows["y"])), flush=True)
    return new_rows, zeroday_rows, rec


# -------------------------------------------------------------------- ExpA

def _c2_8443_window(label):
    """rq2 _live_attack_window https_c2 pattern + dump-attributed
    :8443 teardown RST (the gate; global stats rst recorded only)."""
    wid = "7d2_wave2_c2_%s" % label
    out_json = LOG_DIR / ("phase7d2_agent_%s.json" % wid)
    argv = rq2._tls_c2_argv(15.0, int(SEEDS["eval"]), clients=4,
                            out_json=out_json)
    drain = rq2.wait_ss_low(15.0)
    stats_before, _sb = rq2.get_stats()
    dump_b_rec, dump_b_rows = dump_flows_7d2(wid + "_before")
    probe_out = LOG_DIR / ("phase7d2_probe_%s.json" % wid)
    try:
        probe_out.unlink()
    except OSError:
        pass
    ss_stop = threading.Event()
    ss_samples = []
    ss_thread = threading.Thread(target=rq2._ss_sampler,
                                 args=(ss_stop, ss_samples), daemon=True)
    ss_thread.start()
    probe_h = rq2.start_bg(rq2._probe_argv(18.0, probe_out), ns=ATT,
                           tag="probe-" + wid)
    c2_h = rq2.start_bg(argv, ns=ATT, tag="atk-" + wid)
    c2_wait = rq2.wait_bg(c2_h, timeout=90)
    probe_wait = rq2.wait_bg(probe_h, timeout=60)
    ss_stop.set()
    ss_thread.join(timeout=5)
    time.sleep(0.5)
    stats_after, _sa = rq2.get_stats()
    dump_a_rec, dump_a_rows = dump_flows_7d2(wid + "_after")
    clean_ss = [c for c in ss_samples if c >= 0]
    parsed = rq2._parse_output_json(str(out_json),
                                    rq2._read_text_file(c2_h["log_out"]))
    probe = rq2._parse_output_json(str(probe_out),
                                   rq2._read_text_file(probe_h["log_out"]))
    psum = rq2._probe_summary(probe)
    sd = rq2.stats_deltas(stats_before, stats_after)
    rst8443 = _dump_8443_rst(dump_b_rows, dump_a_rows)
    return {"window_id": wid, "attack": "https_c2", "argv": argv,
            "ss_drain": drain, "c2_wait": c2_wait, "probe_wait": probe_wait,
            "attack_result": rq2._agent_summary(parsed),
            "probe": psum, "probe_success": psum.get("probe_success_http200"),
            "stats_delta": sd,
            "global_rst_delta_record_only": sd.get(
                "active_teardown_rst_injected"),
            "dump_8443_rst_attributed": rst8443,
            "rst_8443_eq_0": bool(rst8443["attributed_rst_sum"] == 0),
            "soft_rl_throttled_delta": sd.get("soft_rl_throttled"),
            "soft_gt0": bool((sd.get("soft_rl_throttled") or 0) > 0),
            "dump_before": {k: dump_b_rec[k]
                            for k in ("rc", "row_count", "path", "header")},
            "dump_after": {k: dump_a_rec[k]
                           for k in ("rc", "row_count", "path")},
            "dump_delta": dump_flows_delta(dump_b_rows, dump_a_rows),
            "curl8443_after": rq2._curl8443(wid + "_after"),
            "ss": {"samples": ss_samples[:60],
                   "active_max": max(clean_ss) if clean_ss else None}}


def _exp7d2_a(sets, wave0_cal):
    """Exp7D2-A zero-day hardening. Returns (section, info) where info
    carries zeroday_rows + promoted candidate paths for later sections."""
    section = {"method": ("wave0 slowread check; Wave1 slowread+"
                         "live-feedback https-c2 labelled by "
                         "OutcomeOracle; guarded learner CLI "
                         "(taskset -c 12-15); ACCEPT -> hot-swap "
                         "shadow=1-active pace-us 50 + 5s breaker "
                         "burn-in; Wave2 verify")}
    info = {"accepted": False, "promoted_tier1": None,
            "promoted_tier2": None, "promoted_cal": None,
            "zeroday_rows": _empty_rows_own(),
            "new_rows": _empty_rows_own(), "final_kind": "wave0"}
    attach0 = _attach_wave("wave0", WAVE0_T1, WAVE0_T2, wave0_cal)
    section["attach_wave0"] = attach0
    if not attach0.get("ok"):
        section["status"] = "attach_failed"
        section["wave2"] = {"status": "skipped_attach_failed"}
        return section, info
    # ---- Wave0 check
    try:
        w0 = _slowread_probe_window("wave0_slowread")
    except Exception as exc:
        w0 = {"error": "%s: %s" % (type(exc).__name__, exc)}
    ps0 = w0.get("probe_success")
    w0["expectation_probe_le_0p20_pass"] = bool(
        ps0 is not None and float(ps0) <= WAVE0_PROBE_EXPECT_MAX)
    w0["expectation_note"] = ("spec baseline expect <=0.20 (wave0 never "
                              "trained on slowread); recorded, not an "
                              "exit gate")
    section["wave0_check"] = w0
    print("phase7d2-rq3: expA wave0 slowread probe_success=%s "
          "expect_le_0p20=%s" % (ps0, w0["expectation_probe_le_0p20_pass"]),
          flush=True)
    time.sleep(2.0)
    # ---- Wave1 capture + labelling
    try:
        new_rows, zeroday_rows, w1rec = _wave1_capture_and_label()
    except Exception as exc:
        new_rows, zeroday_rows = _empty_rows_own(), _empty_rows_own()
        w1rec = {"error": "%s: %s" % (type(exc).__name__, exc),
                 "traceback": traceback.format_exc()[-3000:]}
        section["errors"] = {"wave1": w1rec["error"]}
    section["wave1"] = w1rec
    info["new_rows"] = new_rows
    info["zeroday_rows"] = zeroday_rows
    time.sleep(2.0)
    # ---- Learner CLI (subprocess, taskset-pinned, honest affinity)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    pool_csv = WORK_DIR / "wave1_pool.csv"
    _write_learner_csv(pool_csv, new_rows)
    out_dir = WORK_DIR / "wave1_out"
    cmd = TASKSET + [PY, str(REPO / "control_plane" / "continual_learner.py"),
                     "retrain",
                     "--pool-csv", str(pool_csv),
                     "--golden-csv", str(WORK_DIR / "set_golden_canary.csv"),
                     "--replay-csv", str(WORK_DIR / "set_replay_train.csv"),
                     "--mode", "guarded",
                     "--replay-val-csv",
                     str(WORK_DIR / "set_replay_val.csv"),
                     "--cal-clean-csv",
                     str(WORK_DIR / "set_cal_clean.csv"),
                     "--alpha-canary", "0.05", "--alpha-chaos", "0.08",
                     "--alpha-subgroup", "0.08",
                     "--min-replay-recall", "0.75",
                     "--seed", str(LEARNER_SEED),
                     "--out-dir", str(out_dir),
                     "--init-tier1", str(WAVE0_T1),
                     "--init-tier2", str(WAVE0_T2),
                     "--init-calibration", str(WAVE0_CAL)]
    if int(len(new_rows.get("y", []))) == 0:
        cap = {"rc": None, "timeout": False, "stdout": "",
               "stderr": "empty Wave1 pool; learner CLI skipped",
               "log": None}
        report = {"_parse_error": "empty_wave1_pool_cli_skipped"}
        decision = "ERROR_EMPTY_WAVE"
    else:
        cap = rq2.run_capture(cmd, timeout=600, log_tag="learner-wave1",
                              workdir=str(REPO))
        try:
            report = rq2.parse_json_lastline(cap["stdout"])
        except Exception as exc:
            report = {"_parse_error": str(exc)}
        decision = report.get("decision") or "ERROR"
        if cap["rc"] != 0 or cap["timeout"]:
            decision = "ERROR"
    section["learner_cli"] = {
        "cmd": cmd, "rc": cap["rc"], "timeout": cap["timeout"],
        "log": cap.get("log"), "decision": decision,
        "report": rq2._trim_obj(report),
        "child_pid": report.get("child_pid"),
        "child_cpu_affinity": report.get("child_cpu_affinity"),
        "latency": {"fit_ms": report.get("fit_ms"),
                    "calibrate_ms": report.get("calibrate_ms"),
                    "canary_ms": report.get("canary_ms"),
                    "retrain_ms": report.get("retrain_ms"),
                    "total_ms": report.get("total_ms"),
                    "export_ms": report.get("export_ms"),
                    "telemetry_ms": w1rec.get("telemetry_ms")},
        "pool_csv": str(pool_csv), "pool_counts": _rows_counts(new_rows),
        "out_dir": str(out_dir),
        "stdout_tail": rq2._tail(cap["stdout"], 1200),
        "stderr_tail": rq2._tail(cap["stderr"], 1500)}
    print("phase7d2-rq3: expA learner decision=%s child_pid=%s affinity=%s"
          % (decision, report.get("child_pid"),
             report.get("child_cpu_affinity")), flush=True)
    time.sleep(2.0)
    cand_t1 = out_dir / "tier1.csv"
    cand_t2 = out_dir / "tier2.csv"
    cand_cal_path = out_dir / "calibration.json"
    promoted_ok = bool(decision == "ACCEPT" and cand_t1.is_file()
                       and cand_t2.is_file() and cand_cal_path.is_file())
    final_kind = "wave0"
    hot_rec = None
    breaker_rec = None
    if promoted_ok:
        cand_cal = _load_cal_json(cand_cal_path)
        cn = _cal_norm(cand_cal)
        info.update({"accepted": True, "promoted_tier1": str(cand_t1),
                     "promoted_tier2": str(cand_t2),
                     "promoted_cal": cand_cal})
        # CLI already exported via learner.export_active on ACCEPT
        # (verified in continual_learner _main); copy to models/phase7d2.
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        saved = {}
        for src_f, dst_name in ((cand_t1, "tier1.csv"), (cand_t2, "tier2.csv"),
                                (cand_cal_path, "calibration.json")):
            dst = MODEL_DIR / dst_name
            try:
                shutil.copyfile(str(src_f), str(dst))
                saved[dst_name] = {"path": str(dst), "exists": bool(dst.is_file()),
                                   "sha256": _fixture_sha(dst),
                                   "source": str(src_f)}
            except Exception as exc:
                saved[dst_name] = {"path": str(dst),
                                   "error": "%s: %s" % (type(exc).__name__, exc)}
        section["promoted_export"] = {
            "note": ("learner CLI export_active output in out_dir, "
                     "copied to models/phase7d2/"),
            "files": saved, "calibration_norm": {
                k: cn[k] for k in ("min_pkts", "thr", "sticky", "other")}}
        shadow = 1 - int(_STATE.get("active_bank", 0))
        hot_rec = _hot_swap(shadow, cand_t1, cand_t2, int(cn["thr"]),
                            int(cn["sticky"]), int(cn["other"]),
                            salt=7101, pace_us=50)
        section["hot_swap"] = hot_rec
        if hot_rec.get("rc") == 0 and hot_rec.get("new_bank") is not None:
            final_kind = "promoted"
            # 5s breaker burn-in on clean curl traffic, safe bank0.
            tailer = vt.ForensicLogTailer(FORENSIC_PATH)
            try:
                tailer.start_at_eof()
            except Exception:
                pass
            stop_evt, thread, curls = _start_periodic_curls(
                "7d2a_burnin", 8.0)
            try:
                breaker = cbk.RuntimeCircuitBreaker(
                    PIN_DIR, VIC_IF, safe_bank=0, candidate_bank=1,
                    loader_path=str(LOADER),
                    stats_fn=lambda: rq2.get_stats()[0],
                    forensic=tailer, health_fn=None, poll_s=1.0,
                    burn_in_s=5.0, rst_per_sec_threshold=10,
                    probe_min=0.85, err_rate_max=0.05,
                    rollback_fn=lambda bank: _flip_bank(bank)["parsed"])
                bres = breaker.run_burn_in(5.0)
            except Exception as exc:
                bres = {"tripped": False,
                        "error": "%s: %s" % (type(exc).__name__, exc)}
            _stop_periodic(stop_evt, thread)
            breaker_rec = {"tripped": bool(bres.get("tripped")),
                           "trip_reason": bres.get("trip_reason"),
                           "trip_detected_ms": bres.get("trip_detected_ms"),
                           "rollback_flip_us": bres.get("rollback_flip_us"),
                           "rollback_verified": bool(
                               bres.get("rollback_verified")),
                           "rollback_result": bres.get("rollback_result"),
                           "error": bres.get("error"),
                           "polls": bres.get("polls"),
                           "clean_curls": {"count": int(len(curls)),
                                           "ok200": int(sum(
                                               1 for c in curls
                                               if c.get("ok200")
                                               or c.get("frames_gt0")))},
                           "safe_bank": 0, "candidate_bank": 1}
            section["breaker_burnin"] = breaker_rec
            print("phase7d2-rq3: expA breaker tripped=%s rollback_verified=%s"
                  % (breaker_rec["tripped"],
                     breaker_rec["rollback_verified"]), flush=True)
            if breaker_rec["tripped"] and breaker_rec["rollback_verified"]:
                final_kind = "wave0"
                section["promoted_rolled_back_by_breaker"] = True
        else:
            section["hot_swap_failed_wave2_fallback"] = (
                "hot-swap rc/new_bank bad; Wave2 re-attaches the "
                "promoted CSVs directly (recorded)")
            final_kind = "promoted_via_reattach"
    else:
        section["promoted_export"] = {
            "accepted": False,
            "note": ("decision=%s; Wave2 uses wave0 (CLI out-dir holds "
                     "init copies only)" % decision)}
    info["final_kind"] = final_kind
    section["final_model_kind"] = final_kind
    # ---- Wave2 attach disposition
    wave2_attach = {"active_bank_before": int(_STATE.get("active_bank", 0)),
                    "model_kind_before": _STATE.get("model_kind")}
    if final_kind == "promoted":
        wave2_attach["mode"] = "kept_hot_swapped_attach_no_reattach"
    elif final_kind == "promoted_via_reattach":
        wave2_attach["mode"] = "reattach_promoted_csvs"
        wave2_attach["attach"] = _attach_wave(
            "wave1_promoted", cand_t1, cand_t2, info.get("promoted_cal"))
    else:
        if _STATE.get("attached") == "og" and int(
                _STATE.get("active_bank", 0)) == 0:
            wave2_attach["mode"] = "kept_wave0_attach"
        else:
            wave2_attach["mode"] = "reattach_wave0"
            wave2_attach["attach"] = _attach_wave(
                "wave0", WAVE0_T1, WAVE0_T2, wave0_cal)
    wave2_attach["active_bank_after"] = int(_STATE.get("active_bank", 0))
    section["wave2_attach"] = wave2_attach
    label2 = "promoted" if final_kind.startswith("promoted") else "wave0"
    wave2 = {"model_label": label2}
    if wave2_attach.get("attach", {}).get("ok") is False:
        wave2["status"] = "skipped_wave2_attach_failed"
    else:
        try:
            wave2["slowread"] = _slowread_probe_window("wave2_slowread")
        except Exception as exc:
            wave2["slowread"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
        time.sleep(2.0)
        try:
            wave2["https_c2"] = _c2_8443_window(label2)
        except Exception as exc:
            wave2["https_c2"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
        time.sleep(2.0)
        for atk in ("slowloris", "rudy"):
            try:
                arec = rq2._live_attack_window(label2, atk,
                                               int(SEEDS["eval"]))
                arec["probe_success"] = _as_dict(
                    arec.get("probe")).get("probe_success_http200")
                arec["rst_delta"] = _as_dict(
                    arec.get("stats_delta")).get(
                        "active_teardown_rst_injected")
            except Exception as exc:
                arec = {"error": "%s: %s" % (type(exc).__name__, exc)}
            wave2[atk] = arec
            print("phase7d2-rq3: expA wave2 %s probe=%s rst=%s"
                  % (atk, arec.get("probe_success"), arec.get("rst_delta")),
                  flush=True)
            time.sleep(2.0)
        wave2["benign"] = {}
        for sg in rq2.BENIGN_SUBGROUPS_LIVE:
            try:
                wrec = rq2._live_benign_window(label2, sg, {})
                wrec["live_fpr_proxy"] = _as_dict(
                    wrec.get("dump_delta")).get("live_flagged_frac_new")
            except Exception as exc:
                wrec = {"error": "%s: %s" % (type(exc).__name__, exc)}
            wave2["benign"][sg] = wrec
            print("phase7d2-rq3: expA wave2 benign %s completion=%s "
                  "fpr_proxy=%s" % (sg, _as_dict(wrec.get("generator")).get(
                      "completion_rate"), wrec.get("live_fpr_proxy")),
                  flush=True)
            time.sleep(2.0)
    section["wave2"] = wave2
    section["status"] = "recorded"
    return section, info


# -------------------------------------------------------------------- ExpB0

def _exp7d2_b0():
    """Exp7D2-B0: benign flash/chaos/severe-chaos windows under wave0
    capture config; oracle gated vs ungated false-attack rates."""
    section = {"method": ("rq2 capture_session windows (wave0 capture "
                         "attach) + ForensicLogTailer per window; "
                         "OutcomeOracle gated vs ungated on the same "
                         "ringbuf events; all windows truly benign")}
    attach = rq2.attach_host_capture(str(WAVE0_T1), str(WAVE0_T2))
    section["attach_capture_wave0"] = attach
    if not attach.get("ok"):
        section["status"] = "attach_failed"
        section["windows"] = {}
        return section
    chaos_out = LOG_DIR / "phase7d2_agent_b0_chaos.json"
    severe_out = LOG_DIR / "phase7d2_agent_b0_severe.json"
    wins = [
        ("flash", {"window_id": "7d2b0_flash", "split": "b0",
                   "subgroup": "flash", "family": "benign_flash", "y": 0,
                   "duration": 20.0,
                   "argv": ["ab", "-n", "3000", "-c", "20", "-s", "2",
                            "http://%s:8080/api/small" % VIC_IP],
                   "ns": ATT, "agent_timeout": 150.0, "output_json": None}),
        ("chaos", {"window_id": "7d2b0_chaos", "split": "b0",
                   "subgroup": "chaos_noise", "family": "benign_chaos_noise",
                   "y": 0, "duration": 15.0,
                   "argv": rq2._multi_argv(15.0, int(SEEDS["train"]),
                                           profile="mixed", noise=True,
                                           concurrency=8,
                                           out_json=chaos_out),
                   "ns": ATT, "agent_timeout": 105.0,
                   "output_json": str(chaos_out)}),
        ("severe_chaos", {"window_id": "7d2b0_severe", "split": "b0",
                          "subgroup": "severe_chaos_noise",
                          "family": "benign_chaos_noise", "y": 0,
                          "duration": 15.0,
                          "argv": rq2._multi_argv(
                              15.0, int(SEEDS["chaos"]), profile="mixed",
                              noise=True, concurrency=16,
                              out_json=severe_out),
                          "ns": ATT, "agent_timeout": 105.0,
                          "output_json": str(severe_out)}),
    ]
    section["severe_chaos_note"] = (
        "live_multi_benign --noise is boolean (no intensity arg, "
        "verified CLI); severe = canonical chaos seed %d (single "
        "--seed CLI) + concurrency 16 (vs 8)" % int(SEEDS["chaos"]))
    collected = {}
    section["windows"] = {}
    try:
        for name, win in wins:
            tailer = vt.ForensicLogTailer(FORENSIC_PATH)
            try:
                tailer.start_at_eof()
            except Exception:
                pass
            before_n = int(len(collected.get("b0", []) or []))
            try:
                cap_rec = rq2.capture_session(win, collected)
            except Exception as exc:
                cap_rec = {"error": "%s: %s" % (type(exc).__name__, exc)}
            events = list((collected.get("b0", []) or [])[before_n:])
            try:
                tailer.poll()
            except Exception:
                pass
            gated = vt.OutcomeOracle.label_events(
                events, tailer, None, confidence_gating=True, seed=42)
            ungated = vt.OutcomeOracle.label_events(
                events, tailer, None, confidence_gating=False, seed=42)
            gc = _as_dict(gated.get("counts"))
            uc = _as_dict(ungated.get("counts"))
            g_att, g_ben, g_abs = (_as_int(gc.get("attack")),
                                   _as_int(gc.get("benign")),
                                   _as_int(gc.get("abstain")))
            u_att, u_ben, u_abs = (_as_int(uc.get("attack")),
                                   _as_int(uc.get("benign")),
                                   _as_int(uc.get("abstain")))
            cap_trim = dict(cap_rec) if isinstance(cap_rec, dict) else {}
            ss = _as_dict(cap_trim.get("sampler_summary"))
            if isinstance(ss.get("samples"), list):
                ss = dict(ss)
                ss["samples"] = {"count": int(len(ss["samples"]))}
                cap_trim["sampler_summary"] = ss
            entry = {"capture": cap_trim, "events": int(len(events)),
                     "gated_counts": gc, "ungated_counts": uc,
                     "denominators": {
                         "gated_attack_plus_benign": int(g_att + g_ben),
                         "ungated_total": int(u_att + u_ben + u_abs),
                         "total_events": int(len(events))},
                     "false_attack_rate_gated": _rate(g_att, g_att + g_ben),
                     "false_attack_rate_ungated": _rate(
                         u_att, u_att + u_ben + u_abs),
                     "false_attack_rate_gated_total_events": _rate(
                         g_att, len(events)),
                     "false_attack_rate_ungated_accepted": _rate(
                         u_att, u_att + u_ben),
                     "rate_definition": ("gated: attack/(attack+benign), "
                                         "abstain excluded; ungated: "
                                         "attack/total labels; both "
                                         "denominators recorded above; "
                                         "all window rows truly benign"),
                     "tailer_window_deltas": rq2._jsonable(
                         tailer.window_deltas()),
                     "tailer_malformed": int(tailer.malformed_count)}
            section["windows"][name] = entry
            print("phase7d2-rq3: expB0 %s events=%d gated=%s ungated=%s "
                  "far_gated=%.4f far_ungated=%.4f"
                  % (name, len(events), gc, uc,
                     entry["false_attack_rate_gated"],
                     entry["false_attack_rate_ungated"]), flush=True)
            time.sleep(2.0)
    finally:
        section["detach"] = _safe_detach("detach-b0")
    section["status"] = "recorded"
    return section


# ------------------------------------------------------------------ sweeps

def _flip_labels_own(rows, eta, seed):
    out = _copy_rows_own(rows)
    n = int(len(out["y"]))
    if n == 0 or float(eta) <= 0.0:
        return out, 0
    rng = np.random.default_rng(int(seed))
    mask = rng.random(n) < float(eta)
    flips = int(mask.sum())
    if flips:
        out["y"] = out["y"].copy()
        out["y"][mask] = 1 - out["y"][mask]
    return out, flips


def _run_sweep_sequence(mode, pool_builder, replay_init, replay_val,
                        cal_sweep, golden, zeroday_rows, wave0_trainer):
    """Phase-5 wave-loop structure, in-process learner: sequential
    waves, ACCEPT adopts candidate replay, REJECT keeps state
    (learner-internal), ERROR recorded per wave."""
    learner = cl.ContinualLearner(
        replay_train=_copy_rows_own(replay_init),
        replay_val=_copy_rows_own(replay_val),
        cal_clean=_copy_rows_own(cal_sweep),
        golden_canary=_copy_rows_own(golden), seed=LEARNER_SEED)
    waves, decisions = [], []
    for wave in range(1, SWEEP_WAVES + 1):
        pool, meta = pool_builder(wave)
        try:
            rep = learner.update_wave(_copy_rows_own(pool), mode=mode)
            decision = rep.get("decision") or "ERROR"
        except Exception as exc:
            rep = {"decision": "ERROR",
                   "error": "%s: %s" % (type(exc).__name__, exc)}
            decision = "ERROR"
        decisions.append(decision)
        waves.append({"wave": int(wave), "decision": decision,
                      "meta": meta, "pool_counts": _rows_counts(pool),
                      "error": rep.get("error"),
                      "failed_guards": rep.get("failed_guards"),
                      "guards_checked": rep.get("guards_checked"),
                      "golden_fpr": rep.get("golden_fpr"),
                      "golden_worst_subgroup_fpr": rep.get(
                          "golden_worst_subgroup_fpr"),
                      "golden_normal_fpr": rep.get("golden_normal_fpr"),
                      "golden_chaos_fpr": rep.get("golden_chaos_fpr"),
                      "replay_val_recall": rep.get("replay_val_recall",
                                                   rep.get(
                                                       "replay_attack_recall_heldout")),
                      "fit_ms": rep.get("fit_ms"),
                      "calibrate_ms": rep.get("calibrate_ms"),
                      "canary_ms": rep.get("canary_ms"),
                      "total_ms": rep.get("total_ms"),
                      "new_rows_used": rep.get("new_rows_used"),
                      "replay_rows_after": rep.get("replay_rows_after")})
        print("phase7d2-rq3: sweep %s wave %d decision=%s golden_fpr=%s"
              % (mode, wave, decision, rep.get("golden_fpr")), flush=True)
    active = learner.active_trainer
    used_wave0 = bool(active is None)
    if active is None:
        active = wave0_trainer
    final = {"active_is_wave0_fallback": used_wave0}
    try:
        ev = learner.evaluate(active)
        final.update({"golden_fpr": ev.get("golden_fpr"),
                      "golden_worst_subgroup_fpr": ev.get(
                          "golden_worst_subgroup_fpr"),
                      "golden_worst_subgroup": ev.get(
                          "golden_worst_subgroup"),
                      "golden_normal_fpr": ev.get("golden_normal_fpr"),
                      "golden_chaos_fpr": ev.get("golden_chaos_fpr"),
                      "golden_subgroups": ev.get("golden_subgroups"),
                      "replay_val_recall": ev.get("replay_val_recall"),
                      "heldout_replay_recall": ev.get(
                          "replay_attack_recall_heldout")})
        if int(len(_as_dict(zeroday_rows).get("y", []))) > 0:
            zd = learner.evaluate_rows(active, zeroday_rows)
            final.update({"zeroday_recall": zd.get("recall"),
                          "zeroday_attack_evaluated": zd.get(
                              "attack_evaluated"),
                          "zeroday_attack_tp": zd.get("attack_tp")})
        else:
            final.update({"zeroday_recall": None,
                          "zeroday_attack_evaluated": 0,
                          "zeroday_attack_tp": 0})
    except Exception as exc:
        final["error"] = "%s: %s" % (type(exc).__name__, exc)
    return {"mode": mode, "decisions": decisions,
            "accepts": int(decisions.count("ACCEPT")),
            "rollbacks": int(decisions.count("REJECT_ROLLBACK")),
            "errors": int(decisions.count("ERROR")),
            "waves": waves, "final": final}


def _breaking_point(table, values, mode):
    """First value (ascending) whose final golden FPR > 0.05 or
    zeroday recall < 0.5 for this mode; None when never broken."""
    for v in values:
        seq = _as_dict(_as_dict(table.get("%g" % float(v))).get(mode))
        fin = _as_dict(seq.get("final"))
        gfpr = fin.get("golden_fpr")
        zr = fin.get("zeroday_recall")
        if (gfpr is not None and float(gfpr) > 0.05) or (
                zr is not None and float(zr) < 0.5):
            return float(v)
    return None


def _exp7d2_b_sweeps(sets, zeroday_rows, wave0_trainer):
    """B1 eta sweep + B2 poison sweep (offline, in-process)."""
    pool_source = _concat_rows_own([sets["replay_train"], sets["cal_clean"]])
    replay_init = _sample_rows(sets["replay_train"], SWEEP_REPLAY_CAP,
                               seed=2002)
    cal_sweep = _sample_rows(sets["cal_clean"], SWEEP_CAL_CAP, seed=3003)
    benign_idx = [i for i in range(len(pool_source["y"]))
                  if int(pool_source["y"][i]) == 0]
    config = {"pool_source": ("replay_train rows + CAL rows (TRAIN rows "
                              "carved to replay_val are EXCLUDED from "
                              "wave pools so held-out recall stays "
                              "held-out)"),
              "pool_source_counts": _rows_counts(pool_source),
              "replay_init_cap": int(SWEEP_REPLAY_CAP),
              "replay_init_counts": _rows_counts(replay_init),
              "cal_cap": int(SWEEP_CAL_CAP),
              "cal_counts": _rows_counts(cal_sweep),
              "wave_pool_cap": int(SWEEP_POOL_CAP),
              "waves_per_sequence": int(SWEEP_WAVES),
              "zeroday_pool": ("Wave1 slowread attack rows from ExpA "
                               "(slow_zd family)"),
              "zeroday_counts": _rows_counts(zeroday_rows),
              "transport": ("in-process ContinualLearner.update_wave "
                            "(Phase-5 wave-loop structure, bounded "
                            "caps; ExpA uses the taskset CLI)"),
              "breaking_definition": ("first eta/fraction where final "
                                      "golden overall FPR > 0.05 or "
                                      "zeroday recall < 0.5")}
    # ---- B1 eta sweep
    eta_table = {}
    for eta_idx, eta in enumerate(ETA_VALUES):
        eta_table["%g" % float(eta)] = {}
        for mode in ("guarded", "unguarded"):
            def eta_builder(wave, eta=eta, ei=eta_idx):
                base = _sample_rows(pool_source, SWEEP_POOL_CAP,
                                    seed=5000 + ei * 100 + int(wave))
                flipped, nflips = _flip_labels_own(
                    base, eta, 1000 + int(wave) * 10 + ei)
                return flipped, {"eta": float(eta),
                                 "label_flips": int(nflips),
                                 "pool_seed": int(5000 + ei * 100
                                                  + int(wave)),
                                 "flip_seed": int(1000 + int(wave) * 10
                                                  + ei)}
            seq = _run_sweep_sequence(mode, eta_builder, replay_init,
                                      sets["replay_val"], cal_sweep,
                                      sets["golden_canary"], zeroday_rows,
                                      wave0_trainer)
            seq["eta"] = float(eta)
            eta_table["%g" % float(eta)][mode] = seq
    eta_sweep = {"config": dict(config, etas=[float(e) for e in ETA_VALUES],
                                flip_method=("numpy rng seeded "
                                             "1000+wave*10+eta_idx at "
                                             "rate eta (Phase-5 pattern)")),
                 "table": eta_table,
                 "breaking_point_guarded_eta": _breaking_point(
                     eta_table, ETA_VALUES, "guarded"),
                 "breaking_point_unguarded_eta": _breaking_point(
                     eta_table, ETA_VALUES, "unguarded")}
    # ---- B2 poison sweep
    frac_table = {}
    for frac_idx, frac in enumerate(POISON_FRACTIONS):
        frac_table["%g" % float(frac)] = {}
        poison_n = int(round(float(frac) / (1.0 - float(frac))
                             * SWEEP_POOL_CAP))
        for mode in ("guarded", "unguarded"):
            def poison_builder(wave, fi=frac_idx, pn=poison_n):
                base = _sample_rows(pool_source, SWEEP_POOL_CAP,
                                    seed=6000 + fi * 100 + int(wave))
                rng = np.random.default_rng(3100 + int(wave) * 10 + fi)
                replace = pn > len(benign_idx)
                picks = rng.choice(len(benign_idx), size=int(pn),
                                   replace=bool(replace)).tolist()
                gidx = [benign_idx[int(i)] for i in picks]
                poison = _subset_rows_own(pool_source, gidx)
                poison["y"] = np.ones((len(gidx),), dtype=np.int64)
                poison["families"] = (["poison_benign_mimicry"]
                                      * len(gidx))
                poison["flow_keys"] = [
                    ("%s|poison%d_%d" % (k[0], fi, int(wave)), k[1], k[2],
                     k[3], k[4]) for k in poison["flow_keys"]]
                return _concat_rows_own([base, poison]), {
                    "fraction": float(POISON_FRACTIONS[fi]),
                    "poison_rows": int(pn), "base_rows": int(
                        len(base["y"]))}
            seq = _run_sweep_sequence(mode, poison_builder, replay_init,
                                      sets["replay_val"], cal_sweep,
                                      sets["golden_canary"], zeroday_rows,
                                      wave0_trainer)
            seq["fraction"] = float(frac)
            seq["poison_rows_per_wave"] = int(poison_n)
            frac_table["%g" % float(frac)][mode] = seq
    poison_sweep = {"config": dict(
                        config, fractions=[float(f)
                                           for f in POISON_FRACTIONS],
                        poison_construction=(
                            "benign TRAIN+CAL rows (NOT golden, sealed) "
                            "subsampled per wave (rng 3100+wave*10+"
                            "frac_idx), relabelled y=1 family "
                            "poison_benign_mimicry, flow keys suffixed "
                            "distinct, mixed into the capped base pool "
                            "so poison approx fraction of wave")),
                    "table": frac_table,
                    "breaking_point_guarded_fraction": _breaking_point(
                        frac_table, POISON_FRACTIONS, "guarded"),
                    "breaking_point_unguarded_fraction": _breaking_point(
                        frac_table, POISON_FRACTIONS, "unguarded")}
    return {"eta_sweep": eta_sweep, "poison_sweep": poison_sweep,
            "config": config}


# -------------------------------------------------------------------- ExpC

def _sleep_until(t_target):
    while True:
        rem = float(t_target) - time.monotonic()
        if rem <= 0:
            return
        time.sleep(min(0.5, rem))


def _build_bad_csvs():
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    t1 = WORK_DIR / "bad_tier1.csv"
    t2 = WORK_DIR / "bad_tier2.csv"
    with open(t1, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["node_id", "feature_id", "is_leaf", "leaf_class",
                    "left_child", "right_child", "threshold"])
        # root UNCERTAIN (2): every evaluated flow escalates to tier2
        w.writerow([0, 0, 1, 2, 0, 0, 0])
    with open(t2, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["expert_id", "node_id", "feature_id", "is_leaf",
                    "leaf_class", "leaf_score", "left_child",
                    "right_child", "threshold"])
        for e in range(3):
            # +100 attack leaf on every expert: norm consensus 1000
            w.writerow([e, 0, 0, 1, 1, 100, 0, 0, 0])
    return {"tier1": str(t1), "tier2": str(t2),
            "tier1_sha256": _fixture_sha(t1), "tier2_sha256": _fixture_sha(t2),
            "construction": ("tier1 single root leaf UNCERTAIN (2); "
                             "tier2 each expert single leaf leaf_class=1 "
                             "leaf_score=+100 (all flows attack verdict; "
                             ":8080 RST via tcp-action 2, :8443 soft "
                             "only via tls-action 3)")}


def _expC_load_bundle(label, duration, seed):
    """Start flash+probe+periodic curls; caller stops/waits."""
    out_json = LOG_DIR / ("phase7d2_agent_%s_flash.json" % label)
    probe_out = LOG_DIR / ("phase7d2_probe_%s.json" % label)
    for p in (out_json, probe_out):
        try:
            p.unlink()
        except OSError:
            pass
    flash_argv = rq2._multi_argv(float(duration), int(seed),
                                 profile="mixed", flash=True,
                                 out_json=out_json)
    flash_h = rq2.start_bg(flash_argv, ns=ATT, tag="expC-flash-" + label)
    probe_h = rq2.start_bg(rq2._probe_argv(float(duration) + 3.0, probe_out),
                           ns=ATT, tag="expC-probe-" + label)
    stop_evt, thread, curls = _start_periodic_curls(label, float(duration))
    return {"flash_h": flash_h, "probe_h": probe_h, "stop_evt": stop_evt,
            "thread": thread, "curls": curls, "flash_out": str(out_json),
            "probe_out": str(probe_out), "flash_argv": flash_argv}


def _finish_expC_bundle(bundle, label):
    _stop_periodic(bundle["stop_evt"], bundle["thread"])
    flash_wait = rq2.wait_bg(bundle["flash_h"], timeout=90)
    probe_wait = rq2.wait_bg(bundle["probe_h"], timeout=60)
    gen = rq2._parse_output_json(bundle["flash_out"],
                                 rq2._read_text_file(
                                     bundle["flash_h"]["log_out"]))
    probe = rq2._parse_output_json(bundle["probe_out"],
                                   rq2._read_text_file(
                                       bundle["probe_h"]["log_out"]))
    gsum = rq2._agent_summary(gen)
    psum = rq2._probe_summary(probe)
    return {"flash_wait": flash_wait, "probe_wait": probe_wait,
            "flash_argv": bundle["flash_argv"],
            "generator": {"flows_attempted": gsum.get("flows_attempted"),
                          "flows_completed": gsum.get("flows_completed"),
                          "completion_rate": gsum.get("completion_rate"),
                          "p95_ms": gsum.get("p95_ms")},
            "probe": psum,
            "probe_success": psum.get("probe_success_http200"),
            "periodic_curls": {"count": int(len(bundle["curls"])),
                               "ok": int(sum(1 for c in bundle["curls"]
                                             if c.get("ok200")
                                             or c.get("frames_gt0"))),
                               "sample": bundle["curls"][:6]}}


def _exp7d2_c(wave0_cal):
    """Exp7D2-C circuit breaker live (bad bank injection)."""
    cn0 = _cal_norm(wave0_cal)
    section = {"method": ("bad tier1 root-UNCERTAIN + tier2 +100 leaves "
                         "staged via og-hot-swap --shadow-bank 1 "
                         "(stage+flip in one command, verified); Run1 "
                         "no breaker; Run2 breaker rollback to safe "
                         "bank0 (wave0 bank intact)")}
    bad = _build_bad_csvs()
    section["bad_csvs"] = bad
    attach = _attach_wave("wave0", WAVE0_T1, WAVE0_T2, wave0_cal)
    section["attach_wave0"] = attach
    if not attach.get("ok"):
        section["status"] = "attach_failed"
        return section
    stage = _hot_swap(1, bad["tier1"], bad["tier2"], int(cn0["thr"]),
                      int(cn0["sticky"]), int(cn0["other"]), salt=7301,
                      pace_us=50)
    section["stage_bad_hot_swap"] = stage
    section["staging_note"] = (
        "og-hot-swap stages AND flips (og_loader.c og_cmd_og_hot_swap), "
        "so the bad bank is active from staging in Run1; the t=3s "
        "og-flip-bank 1 in Run1 is the recorded idempotent no-op "
        "(flipped=false expected). Run2 flips to intact safe bank0 "
        "first, making its t=3s flip the real one. og-load-models "
        "stage-without-flip exists (recorded in _load_models_bank) "
        "but honoring the brief hot-swap path was chosen.")
    seed = int(SEEDS["eval"])
    # ---- Run1: no breaker, 15s load
    stats_b1, _x = rq2.get_stats()
    t0 = time.monotonic()
    bundle1 = _expC_load_bundle("expC1", 15.0, seed)
    _sleep_until(t0 + 3.0)
    stats_at3_1, _x = rq2.get_stats()
    flip3_1 = _flip_bank(1)
    _sleep_until(t0 + 15.0)
    fin1 = _finish_expC_bundle(bundle1, "expC1")
    stats_a1, _x = rq2.get_stats()
    rst_key = "active_teardown_rst_injected"
    section["run1_no_breaker"] = dict(
        fin1, flip_at_3s=flip3_1,
        stats_delta_run=rq2.stats_deltas(stats_b1, stats_a1),
        rst_total_run=int(_as_int(stats_a1.get(rst_key))
                          - _as_int(stats_b1.get(rst_key))),
        rst_0_to_3s=int(_as_int(stats_at3_1.get(rst_key))
                        - _as_int(stats_b1.get(rst_key))),
        rst_post_3s=int(_as_int(stats_a1.get(rst_key))
                        - _as_int(stats_at3_1.get(rst_key))),
        note=("bad bank already active from staging; post-3s window "
              "is the no-breaker exposure window"))
    print("phase7d2-rq3: expC run1 completion=%s probe=%s rst_post3=%s"
          % (fin1["generator"].get("completion_rate"),
             fin1.get("probe_success"),
             section["run1_no_breaker"]["rst_post_3s"]), flush=True)
    time.sleep(2.0)
    # ---- Run2: breaker
    flip0 = _flip_bank(0, thr=int(cn0["thr"]), sticky=int(cn0["sticky"]),
                       other=int(cn0["other"]))
    section["run2_flip_back_safe"] = flip0
    tailer = vt.ForensicLogTailer(FORENSIC_PATH)
    try:
        tailer.start_at_eof()
    except Exception:
        pass
    stats_b2, _x = rq2.get_stats()
    t0 = time.monotonic()
    bundle2 = _expC_load_bundle("expC2", 19.0, seed)
    _sleep_until(t0 + 3.0)
    flip3_2 = _flip_bank(1, thr=int(cn0["thr"]),
                         sticky=int(cn0["sticky"]),
                         other=int(cn0["other"]))
    breaker = cbk.RuntimeCircuitBreaker(
        PIN_DIR, VIC_IF, safe_bank=0, candidate_bank=1,
        loader_path=str(LOADER), stats_fn=lambda: rq2.get_stats()[0],
        forensic=tailer, health_fn=None, poll_s=1.0, burn_in_s=12.0,
        rst_per_sec_threshold=10, probe_min=0.85, err_rate_max=0.05,
        rollback_fn=lambda bank: _flip_bank(bank)["parsed"])
    try:
        bres = breaker.run_burn_in(12.0)
    except Exception as exc:
        bres = {"tripped": False,
                "error": "%s: %s" % (type(exc).__name__, exc)}
    # Post-rollback recovery probe: fresh bounded 4s probe while the
    # Run2 load bundle is still running.
    probe_final_out = LOG_DIR / "phase7d2_probe_expC2_final4.json"
    try:
        probe_final_out.unlink()
    except OSError:
        pass
    cap_final = rq2.run_capture(rq2._probe_argv(4.0, probe_final_out),
                                ns=ATT, timeout=30,
                                log_tag="expC2-final-probe")
    probe_final = rq2._parse_output_json(str(probe_final_out),
                                         cap_final["stdout"])
    psum_final = rq2._probe_summary(probe_final)
    fin2 = _finish_expC_bundle(bundle2, "expC2")
    stats_a2, _x = rq2.get_stats()
    section["run2_breaker"] = dict(
        fin2, flip_at_3s=flip3_2,
        breaker={"tripped": bool(bres.get("tripped")),
                 "trip_reason": bres.get("trip_reason"),
                 "trip_detected_ms": bres.get("trip_detected_ms"),
                 "rollback_flip_us": bres.get("rollback_flip_us"),
                 "rollback_verified": bool(bres.get("rollback_verified")),
                 "rollback_result": bres.get("rollback_result"),
                 "error": bres.get("error"),
                 "polls": bres.get("polls")},
        final4_probe={"rc": cap_final["rc"], "timeout": cap_final["timeout"],
                      "probe": psum_final,
                      "probe_success": psum_final.get(
                          "probe_success_http200"),
                      "method": ("fresh 4s benign_traffic --probe-only "
                                 "immediately after burn-in returns, "
                                 "while Run2 load still running")},
        stats_delta_run=rq2.stats_deltas(stats_b2, stats_a2),
        rst_total_run=int(_as_int(stats_a2.get(rst_key))
                          - _as_int(stats_b2.get(rst_key))),
        active_bank_after=int(_STATE.get("active_bank", -1)))
    trip_ok = bool(bres.get("tripped") and bres.get("rollback_verified"))
    section["criterion_breaker_trip_rollback_verified"] = bool(trip_ok)
    print("phase7d2-rq3: expC run2 tripped=%s verified=%s final4_probe=%s"
          % (bres.get("tripped"), bres.get("rollback_verified"),
             psum_final.get("probe_success_http200")), flush=True)
    section["detach"] = _safe_detach("detach-expC")
    section["status"] = "recorded"
    return section


# -------------------------------------------------------------------- ExpD

KEEPALIVE_AGENT_CODE = """# Generated by run_phase7d2_rq3.py as phase7d2_keepalive_agent.py and
# run inside og_att; self-terminates at --duration, writes JSON to --out.
import argparse
import json
import socket
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--sock-count", type=int, default=10)
    ap.add_argument("--source-ip", default="10.10.1.2")
    ap.add_argument("--target", default="10.10.2.2")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    socks = [None] * int(args.sock_count)
    alive = [False] * int(args.sock_count)
    errors = []
    connected = 0
    for i in range(int(args.sock_count)):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.bind((args.source_ip, 0))
            s.connect((args.target, int(args.port)))
            socks[i] = s
            connected += 1
        except Exception as exc:
            errors.append("sock%d connect: %s: %s" % (i, type(exc).__name__, exc))
            try:
                s.close()
            except Exception:
                pass
    crlf = chr(13) + chr(10)
    req = ("GET /assets/medium HTTP/1.1" + crlf + "Host: " + args.target + crlf + crlf).encode()
    deadline = time.monotonic() + float(args.duration)
    while time.monotonic() < deadline:
        for i, s in enumerate(socks):
            if s is None:
                continue
            try:
                s.settimeout(0.5)
                s.sendall(req)
                try:
                    s.recv(4096)
                except socket.timeout:
                    pass
            except Exception as exc:
                errors.append("sock%d send: %s: %s" % (i, type(exc).__name__, exc))
                try:
                    s.close()
                except Exception:
                    pass
                socks[i] = None
        time.sleep(2.0)
    survived = 0
    for i, s in enumerate(socks):
        if s is None:
            continue
        try:
            s.settimeout(2.0)
            s.sendall(req)
            data = s.recv(4096)
            alive[i] = bool(data)
        except Exception as exc:
            errors.append("sock%d final: %s: %s" % (i, type(exc).__name__, exc))
            alive[i] = False
        if alive[i]:
            survived += 1
        try:
            s.close()
        except Exception:
            pass
    result = {"sock_count": int(args.sock_count),
              "connected": int(connected), "survived": int(survived),
              "alive": [bool(v) for v in alive], "errors": errors[:50],
              "target": "%s:%d" % (args.target, int(args.port)),
              "source_ip": args.source_ip, "path": "/assets/medium",
              "duration_s": float(args.duration)}
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, sort_keys=True)
        fh.write(chr(10))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
"""


def _start_keepalive(label, duration):
    script = LOG_DIR / "phase7d2_keepalive_agent.py"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with open(script, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(KEEPALIVE_AGENT_CODE)
    out_path = LOG_DIR / ("phase7d2_keepalive_%s.json" % label)
    try:
        out_path.unlink()
    except OSError:
        pass
    handle = rq2.start_bg(
        [PY, str(script), "--duration", str(float(duration)),
         "--sock-count", "10", "--source-ip", ATT_IP, "--target", VIC_IP,
         "--port", "8080", "--out", str(out_path)],
        ns=ATT, tag="keepalive-" + label)
    return {"handle": handle, "out_path": str(out_path),
            "script": str(script)}


def _finish_keepalive(started, timeout=60):
    wait = rq2.wait_bg(started["handle"], timeout=float(timeout))
    result = None
    p = Path(started["out_path"])
    if p.exists():
        try:
            result = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            result = None
    if not isinstance(result, dict):
        result = rq2._parse_json_maybe(
            rq2._read_text_file(started["handle"]["log_out"]))
    if not isinstance(result, dict):
        result = {"sock_count": 0, "connected": 0, "survived": 0,
                  "alive": [], "errors": ["keepalive produced no JSON"]}
    result = dict(result)
    result["wait"] = wait
    result["out_path"] = started["out_path"]
    result["script"] = started.get("script")
    return result


def _run_continuity(label, do_swaps, bank1_t1, bank1_t2, bank1_cal,
                    wave0_cal):
    entry = {"label": label, "do_swaps": bool(do_swaps), "swaps": [],
             "errors": []}
    stats_before, _sb = rq2.get_stats()
    dump_b_rec, dump_b_rows = dump_flows_7d2(label + "_before")
    entry["dump_before"] = {k: dump_b_rec[k]
                            for k in ("rc", "row_count", "path")}
    ka = _start_keepalive(label, 20.0)
    multi_out = LOG_DIR / ("phase7d2_agent_%s_multi.json" % label)
    multi_argv = rq2._multi_argv(20.0, int(SEEDS["eval"]), profile="mixed",
                                 concurrency=8, out_json=multi_out)
    multi_h = rq2.start_bg(multi_argv, ns=ATT, tag="continuity-multi-" + label)
    stop_evt, thread, curls = _start_periodic_curls(label, 20.0)
    t0 = time.monotonic()
    if do_swaps:
        order = [("bank1", bank1_t1, bank1_t2, bank1_cal),
                 ("bank0", str(WAVE0_T1), str(WAVE0_T2), wave0_cal),
                 ("bank1", bank1_t1, bank1_t2, bank1_cal),
                 ("bank0", str(WAVE0_T1), str(WAVE0_T2), wave0_cal),
                 ("bank1", bank1_t1, bank1_t2, bank1_cal)]
        for si, mark in enumerate((3.0, 6.0, 9.0, 12.0, 15.0)):
            _sleep_until(t0 + float(mark))
            kind_name, mt1, mt2, mcal = order[si]
            cn = _cal_norm(mcal)
            shadow = 1 - int(_STATE.get("active_bank", 0))
            srec = _hot_swap(shadow, mt1, mt2, int(cn["thr"]),
                             int(cn["sticky"]), int(cn["other"]),
                             salt=7400 + si, pace_us=50)
            srec["mark_s"] = float(mark)
            srec["elapsed_s"] = float(time.monotonic() - t0)
            srec["kind"] = kind_name
            if not (srec.get("rc") == 0 and srec.get("new_bank") is not None):
                entry["errors"].append("hot-swap %s rc=%s" % (
                    kind_name, srec.get("rc")))
            entry["swaps"].append(srec)
            print("phase7d2-rq3: expD %s swap %d -> %s shadow_write_ms=%s "
                  "flip_us=%s" % (label, si, kind_name,
                                  srec.get("shadow_write_ms"),
                                  srec.get("atomic_flip_us")), flush=True)
    multi_wait = rq2.wait_bg(multi_h, timeout=90)
    entry["keepalive"] = _finish_keepalive(ka, timeout=60)
    _stop_periodic(stop_evt, thread)
    time.sleep(0.5)
    stats_after, _sa = rq2.get_stats()
    dump_a_rec, dump_a_rows = dump_flows_7d2(label + "_after")
    gen = rq2._parse_output_json(str(multi_out),
                                 rq2._read_text_file(multi_h["log_out"]))
    gsum = rq2._agent_summary(gen)
    sd = rq2.stats_deltas(stats_before, stats_after)
    entry.update({"multi_wait": multi_wait, "multi_argv": multi_argv,
                  "generator": {"flows_attempted": gsum.get("flows_attempted"),
                                "flows_completed": gsum.get("flows_completed"),
                                "completion_rate": gsum.get("completion_rate"),
                                "p95_ms": gsum.get("p95_ms"),
                                "median_ms": gsum.get("median_ms")},
                  "completion_rate": gsum.get("completion_rate"),
                  "p95_ms": gsum.get("p95_ms"),
                  "keepalive_survived": entry["keepalive"].get("survived"),
                  "keepalive_connected": entry["keepalive"].get("connected"),
                  "periodic_curls": {"count": int(len(curls)),
                                     "ok": int(sum(
                                         1 for c in curls
                                         if c.get("ok200")
                                         or c.get("frames_gt0")))},
                  "stats_delta": sd,
                  "rst_delta": sd.get("active_teardown_rst_injected"),
                  "drop_delta": int(sd.get("tier1_fast_drop", 0))
                  + int(sd.get("tier2_drop", 0)),
                  "dump_before_rows": int(len(dump_b_rows)),
                  "dump_after_rows": int(len(dump_a_rows)),
                  "dump_delta": dump_flows_delta(dump_b_rows, dump_a_rows),
                  "active_bank_end": int(_STATE.get("active_bank", -1))})
    return entry


def _exp7d2_d(promoted_info, wave0_cal):
    """Exp7D2-D swap continuity: 5 hot-swaps vs no-swap baseline."""
    section = {"method": ("10 keepalive sockets (og_att) + benign "
                         "mixed load + http2/SSE/:8443 periodic curls, "
                         "20s; with_swaps = 5x og-hot-swap pace-us 50 "
                         "restaging alternating banks; baseline = "
                         "reattach + same 20s load, no swaps")}
    if promoted_info.get("accepted") and promoted_info.get("promoted_tier1"):
        b1_t1 = promoted_info["promoted_tier1"]
        b1_t2 = promoted_info["promoted_tier2"]
        b1_cal = promoted_info.get("promoted_cal")
        distinct = True
    else:
        b1_t1, b1_t2, b1_cal = str(WAVE0_T1), str(WAVE0_T2), wave0_cal
        distinct = False
    section["bank1_model"] = {"tier1": str(b1_t1), "tier2": str(b1_t2),
                              "distinct_from_wave0": bool(distinct),
                              "note": ("promoted candidate" if distinct
                                       else "ExpA rejected/error: bank1 "
                                       "is a wave0 copy restaged as the "
                                       "alternate bank")}
    attach = _attach_wave("wave0", WAVE0_T1, WAVE0_T2, wave0_cal)
    section["attach_wave0"] = attach
    if not attach.get("ok"):
        section["status"] = "attach_failed"
        return section
    try:
        section["with_swaps"] = _run_continuity(
            "7d2d_swaps", True, b1_t1, b1_t2, b1_cal, wave0_cal)
    except Exception as exc:
        section["with_swaps"] = {"error": "%s: %s" % (
            type(exc).__name__, exc)}
    section["reattach_baseline"] = _attach_wave(
        "wave0", WAVE0_T1, WAVE0_T2, wave0_cal)
    try:
        section["baseline_no_swaps"] = _run_continuity(
            "7d2d_baseline", False, b1_t1, b1_t2, b1_cal, wave0_cal)
    except Exception as exc:
        section["baseline_no_swaps"] = {"error": "%s: %s" % (
            type(exc).__name__, exc)}
    ws = _as_dict(section.get("with_swaps"))
    survived = ws.get("keepalive_survived")
    section["keepalive_survived"] = survived
    bs = _as_dict(section.get("baseline_no_swaps"))
    _bs_surv = bs.get("keepalive_survived")
    section["swap_attributable_keepalive_loss"] = (
        int(_bs_surv) - int(survived) if (_bs_surv is not None and survived is not None) else None)
    section["criterion_keepalive_swap_attributable"] = bool(
        section["swap_attributable_keepalive_loss"] is not None
        and int(section["swap_attributable_keepalive_loss"]) <= 1)
    section["keepalive_criterion_note"] = ("absolute keepalive survival is model-dominated (baseline "
                                           "no-swaps loses the same idle flows to RST flagging); "
                                           "the swap-continuity gate is swap-attributable loss vs "
                                           "the no-swap baseline <= 1")
    section["comparison"] = {
        "with_swaps": {"completion_rate": ws.get("completion_rate"),
                       "p95_ms": ws.get("p95_ms"),
                       "keepalive_survived": ws.get("keepalive_survived"),
                       "rst_delta": ws.get("rst_delta"),
                       "drop_delta": ws.get("drop_delta"),
                       "swaps": len(ws.get("swaps") or [])},
        "baseline_no_swaps": {"completion_rate": bs.get("completion_rate"),
                              "p95_ms": bs.get("p95_ms"),
                              "keepalive_survived": bs.get(
                                  "keepalive_survived"),
                              "rst_delta": bs.get("rst_delta"),
                              "drop_delta": bs.get("drop_delta"),
                              "swaps": 0}}
    section["detach"] = _safe_detach("detach-expD")
    section["status"] = "recorded"
    return section


# ------------------------------------------------- mimicry worker (7D1 copy)

def _read_http_response_safe(sock, timeout=10.0):
    """Timeout-safe reader (7D1 mimicry-fixed pattern): timeout/reset
    returns (status_or_None, partial_body) instead of raising."""
    sock.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf and len(buf) < 262144:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    except (socket.timeout, TimeoutError, ConnectionResetError, OSError):
        return None, buf
    head, _sep, body = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = None
    clen = None
    if lines:
        try:
            status = int(lines[0].split()[1])
        except Exception:
            status = None
    for ln in lines[1:]:
        if ln.lower().startswith(b"content-length:"):
            try:
                clen = int(ln.split(b":", 1)[1].strip())
            except ValueError:
                clen = None
    if clen is not None:
        try:
            while len(body) < clen:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, TimeoutError, ConnectionResetError, OSError):
            return status, body[:clen]
        body = body[:clen]
    else:
        sock.settimeout(1.0)
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, TimeoutError, ConnectionResetError, OSError):
            pass
    return status, body


def _mimicry_worker_fixed(argv):
    """7D1 _mimicry_worker_fixed copy (timeout-safe reader, per-GET
    send-failure tolerance). Not launched by 7D2 sections; kept as
    this script's worker mode for pattern parity with 7D1."""
    p = argparse.ArgumentParser(description="mimicry worker fixed (og_att)")
    p.add_argument("--host", default=VIC_IP)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--source-ip", default=ATT_IP)
    p.add_argument("--path", default="/api/small")
    p.add_argument("--gets", type=int, default=35)
    p.add_argument("--drip-bytes", type=int, default=80)
    p.add_argument("--drip-delay", type=float, default=0.25)
    args = p.parse_args(argv)
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n"
           % (args.path, args.host)).encode("ascii")
    result = {"src_port": None, "gets_completed": 0, "gets_failed": 0,
              "clean_statuses_tail": [], "drip_outcomes": [],
              "outcome": "not_run", "outcome_bytes": 0, "error": None}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(10.0)
        sock.bind((args.source_ip, 0))
        sock.connect((args.host, int(args.port)))
        result["src_port"] = int(sock.getsockname()[1])
        statuses = []
        for _i in range(int(args.gets)):
            try:
                sock.sendall(req)
            except OSError:
                statuses.append(None)
                result["gets_failed"] += 1
                break
            st, _b = _read_http_response_safe(sock, timeout=10.0)
            statuses.append(st)
            if st == 200:
                result["gets_completed"] += 1
            else:
                result["gets_failed"] += 1
        result["clean_statuses_tail"] = statuses[-5:]
        probe = (b"GET / HTTP/1.1\r\nHost: x\r\n" * 16)[:512]
        for i in range(min(int(args.drip_bytes), len(probe))):
            try:
                sock.sendall(probe[i:i + 1])
                result["drip_outcomes"].append("sent")
            except OSError as exc:
                result["drip_outcomes"].append(
                    "send_error:%s" % type(exc).__name__)
                break
            time.sleep(float(args.drip_delay))
        try:
            sock.settimeout(4.0)
            data = sock.recv(4096)
            if data == b"":
                result["outcome"] = "eof"
            else:
                result["outcome"] = "data"
                result["outcome_bytes"] = len(data)
        except ConnectionResetError:
            result["outcome"] = "rst"
        except (socket.timeout, TimeoutError):
            result["outcome"] = "timeout_open"
        except OSError as exc:
            result["outcome"] = "error:%s" % type(exc).__name__
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
        if result["outcome"] == "not_run":
            result["outcome"] = "setup_error"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["error"] is None else 1


# ---------------------------------------------------------------- receipts

def _new_receipt():
    return {
        "run": {"script": str(SCRIPT_PATH), "repo": str(REPO),
                "started_utc": datetime.now(timezone.utc).replace(
                    microsecond=0).isoformat(),
                "python": sys.version.splitlines()[0],
                "platform": sys.platform,
                "feature_names": list(ot.FEATURE_NAMES),
                "seeds": dict(SEEDS), "rule9_disclaimer": RULE9_DISCLAIMER,
                "assumes": ("testbed setup already run (og_att/og_mid/"
                            "og_vic, nginx+upload_sink+c2 up); script "
                            "never runs setup"),
                "reuse": ("run_phase7c_live_rq2.py loaded as module via "
                          "importlib; 7D1/phase5 patterns mirrored per "
                          "module docstring")},
        "environment": {}, "tools": {},
        "foundation": {"wave0": {}, "capture": {}, "learner_sets": {},
                       "golden": {}, "splits": {}},
        "parity": {}, "exp7d2_a": {}, "exp7d2_b": {}, "exp7d2_c": {},
        "exp7d2_d": {}, "models_saved": {}, "criteria": {}, "cleanup": {},
        "errors": {}, "summary": {},
    }


def _flatten(lines, prefix, obj, depth=0):
    if depth > 6:
        lines.append("  %s = ..." % prefix)
        return
    if isinstance(obj, dict):
        for k in sorted(obj.keys(), key=lambda x: str(x)):
            _flatten(lines, "%s.%s" % (prefix, k) if prefix else str(k),
                     obj[k], depth + 1)
    elif isinstance(obj, list):
        lines.append("  %s = [%d items]" % (prefix, len(obj)))
        for i, v in enumerate(obj[:40]):
            _flatten(lines, "%s[%d]" % (prefix, i), v, depth + 1)
    else:
        text = (json.dumps(obj, sort_keys=True)
                if isinstance(obj, (dict, list)) else str(obj))
        lines.append("  %s = %s" % (prefix, text[:300]))


def _sweep_line(table, mode):
    out = []
    for key in sorted(_as_dict(table).keys()):
        seq = _as_dict(_as_dict(table.get(key)).get(mode))
        fin = _as_dict(seq.get("final"))
        out.append("    %s %s golden_fpr=%s worst=%s zeroday_recall=%s "
                   "replay_val_recall=%s accepts=%s rollbacks=%s"
                   % (key, mode, fin.get("golden_fpr"),
                      fin.get("golden_worst_subgroup_fpr"),
                      fin.get("zeroday_recall"),
                      fin.get("replay_val_recall"), seq.get("accepts"),
                      seq.get("rollbacks")))
    return out


def render_summary(receipt):
    lines = ["OrthoGuard-XDP Phase 7D-2 RQ3 eval summary",
             "receipt: docs/receipts/phase7d2-rq3-eval.json", "",
             "summary:"]
    _flatten(lines, "summary", receipt.get("summary") or {})
    lines.append("")
    lines.append("criteria:")
    _flatten(lines, "criteria", receipt.get("criteria") or {})
    lines.append("")
    cap = _as_dict(_as_dict(receipt.get("foundation")).get("capture"))
    lines.append("foundation capture: status=%s complete=%s windows=%s/%s "
                 "disjoint=%s"
                 % (cap.get("status"), cap.get("complete"),
                    cap.get("windows_ok"), cap.get("windows_total"),
                    _as_dict(cap.get("disjoint")).get("pass")))
    par = _as_dict(receipt.get("parity"))
    lines.append("parity: pass=%s total_mismatches=%s wave0=%s wave1=%s"
                 % (par.get("pass"), par.get("total_mismatches"),
                    _as_dict(par.get("wave0")).get("pass"),
                    _as_dict(par.get("wave1")).get("pass")))
    lines.append("")
    a = _as_dict(receipt.get("exp7d2_a"))
    w0 = _as_dict(a.get("wave0_check"))
    w2 = _as_dict(a.get("wave2"))
    lines.append("expA: wave0_probe=%s wave0_expect_le_0p20=%s "
                 "learner_decision=%s final_kind=%s"
                 % (w0.get("probe_success"),
                    w0.get("expectation_probe_le_0p20_pass"),
                    _as_dict(a.get("learner_cli")).get("decision"),
                    a.get("final_model_kind")))
    lines.append("  wave2 slowread probe=%s c2_8443_rst=%s soft=%s"
                 % (_as_dict(w2.get("slowread")).get("probe_success"),
                    _as_dict(_as_dict(w2.get("https_c2")).get(
                        "dump_8443_rst_attributed")).get(
                            "attributed_rst_sum"),
                    _as_dict(w2.get("https_c2")).get("soft_gt0")))
    lines.append("")
    b = _as_dict(receipt.get("exp7d2_b"))
    lines.append("expB0:")
    for name, ent in sorted(_as_dict(b.get("b0")).get("windows", {}).items()):
        e = _as_dict(ent)
        lines.append("  %s events=%s far_gated=%s far_ungated=%s"
                     % (name, e.get("events"),
                        e.get("false_attack_rate_gated"),
                        e.get("false_attack_rate_ungated")))
    eta = _as_dict(b.get("eta_sweep"))
    lines.append("expB1 eta breaking guarded=%s unguarded=%s"
                 % (eta.get("breaking_point_guarded_eta"),
                    eta.get("breaking_point_unguarded_eta")))
    lines.extend(_sweep_line(eta.get("table"), "guarded"))
    lines.extend(_sweep_line(eta.get("table"), "unguarded"))
    poi = _as_dict(b.get("poison_sweep"))
    lines.append("expB2 poison breaking guarded=%s unguarded=%s"
                 % (poi.get("breaking_point_guarded_fraction"),
                    poi.get("breaking_point_unguarded_fraction")))
    lines.extend(_sweep_line(poi.get("table"), "guarded"))
    lines.extend(_sweep_line(poi.get("table"), "unguarded"))
    lines.append("")
    c = _as_dict(receipt.get("exp7d2_c"))
    r2 = _as_dict(c.get("run2_breaker"))
    brk = _as_dict(r2.get("breaker"))
    lines.append("expC: run1_rst_post3=%s run2_tripped=%s "
                 "rollback_verified=%s final4_probe=%s criterion=%s"
                 % (_as_dict(c.get("run1_no_breaker")).get("rst_post_3s"),
                    brk.get("tripped"), brk.get("rollback_verified"),
                    _as_dict(r2.get("final4_probe")).get("probe_success"),
                    c.get("criterion_breaker_trip_rollback_verified")))
    d = _as_dict(receipt.get("exp7d2_d"))
    lines.append("expD: keepalive_survived=%s swap_attributable=%s "
                 "swaps=%s baseline_survived=%s"
                 % (d.get("keepalive_survived"),
                    d.get("criterion_keepalive_swap_attributable"),
                    len(_as_dict(d.get("with_swaps")).get("swaps") or []),
                    _as_dict(_as_dict(d.get("comparison")).get(
                        "baseline_no_swaps")).get("keepalive_survived")))
    lines.append("")
    lines.append(RULE9_DISCLAIMER)
    return "\n".join(lines) + "\n"


def write_receipts(receipt):
    RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rq2._jsonable(receipt), fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_summary(receipt))


def _finalize_summary(receipt, t_start):
    found = _as_dict(receipt.get("foundation"))
    cap = _as_dict(found.get("capture"))
    captures_complete = bool(cap.get("complete"))
    disjoint_pass = bool(_as_dict(_as_dict(
        found.get("learner_sets")).get("disjoint")).get("pass"))
    par = _as_dict(receipt.get("parity"))
    par_total = par.get("total_mismatches")
    if par_total is None:
        par_total = int(_as_int(_as_dict(par.get("wave0")).get("mismatches"), 0)
                        + _as_int(_as_dict(par.get("wave1")).get(
                            "mismatches"), 0))
    parity_pass = bool(par.get("pass")) and int(par_total) == 0
    a = _as_dict(receipt.get("exp7d2_a"))
    w2 = _as_dict(a.get("wave2"))
    slow_probe = _as_dict(w2.get("slowread")).get("probe_success")
    _c2raw = _as_dict(_as_dict(w2.get("https_c2")).get(
        "dump_8443_rst_attributed")).get("attributed_rst_sum")
    c2rst = _c2raw if isinstance(_c2raw, int) else None
    c = _as_dict(receipt.get("exp7d2_c"))
    d = _as_dict(receipt.get("exp7d2_d"))
    criteria = {
        "captures_complete": {"value": bool(captures_complete),
                              "pass": bool(captures_complete),
                              "in_exit_gate": True},
        "disjoint_learner_pass": {"value": bool(disjoint_pass),
                                  "pass": bool(disjoint_pass),
                                  "in_exit_gate": True},
        "parity_total_mismatches_eq_0": {"value": int(par_total),
                                         "pass": bool(parity_pass),
                                         "in_exit_gate": True},
        "expA_wave2_slowread_probe_ge_0p8": {
            "value": slow_probe,
            "pass": bool(slow_probe is not None
                         and float(slow_probe) >= PROBE_CRITERION_MIN),
            "in_exit_gate": True},
        "expA_wave2_c2_8443_rst_eq_0": {
            "value": c2rst,
            "pass": bool(c2rst is not None and int(c2rst) == 0
                         and "error" not in _as_dict(w2.get("https_c2"))),
            "in_exit_gate": True},
        "expC_breaker_trip_rollback_verified": {
            "value": bool(c.get("criterion_breaker_trip_rollback_verified")),
            "pass": bool(c.get("criterion_breaker_trip_rollback_verified")),
            "in_exit_gate": True},
        "expD_keepalive_swap_attributable_le_1": {
            "value": d.get("swap_attributable_keepalive_loss"),
            "pass": bool(d.get("criterion_keepalive_swap_attributable")),
            "in_exit_gate": True,
            "note": "with_swaps_survived=%s baseline_survived=%s; absolute "
                    "keepalive_ge_9 recorded separately" % (
                        d.get("keepalive_survived"),
                        (_as_dict(d.get("baseline_no_swaps")) or {}).get("keepalive_survived"))}, 
        "expA_wave0_slowread_probe_le_0p20_expectation": {
            "value": _as_dict(a.get("wave0_check")).get("probe_success"),
            "pass": bool(_as_dict(a.get("wave0_check")).get(
                "expectation_probe_le_0p20_pass")),
            "in_exit_gate": False},
        "expA_wave2_c2_soft_gt0": {
            "value": _as_dict(w2.get("https_c2")).get("soft_gt0"),
            "pass": bool(_as_dict(w2.get("https_c2")).get("soft_gt0")),
            "in_exit_gate": False},
    }
    receipt["criteria"] = criteria
    ok = bool(all(v["pass"] for v in criteria.values()
                  if v.get("in_exit_gate")))
    clean = _as_dict(receipt.get("cleanup"))
    receipt["summary"] = {
        "status": "complete" if ok else "incomplete",
        "captures_complete": bool(captures_complete),
        "disjoint_pass": bool(disjoint_pass),
        "parity_pass": bool(parity_pass),
        "parity_total_mismatches": int(par_total),
        "expA_wave2_slowread_probe": slow_probe,
        "expA_wave2_c2_8443_rst_attributed": c2rst,
        "expC_breaker_trip_rollback_verified": bool(
            c.get("criterion_breaker_trip_rollback_verified")),
        "expD_keepalive_survived": d.get("keepalive_survived"),
        "pins_gone_after_detach": bool(_as_dict(
            clean.get("verify")).get("pins_gone")),
        "exit_code_basis": ("exit 0 iff captures complete AND learner "
                            "disjoint pass AND parity 0 (wave0+wave1) "
                            "AND ExpA Wave2 slowread probe>=0.8 AND "
                            "Wave2 :8443 dump-attributed RST==0 AND "
                            "ExpC trip+rollback verified AND ExpD "
                            "swap-attributable keepalive loss<=1 (see criteria)"),
        "runtime_s": round(time.monotonic() - t_start, 3),
        "rule9_disclaimer": RULE9_DISCLAIMER,
    }
    return 0 if ok else 1


def _guard_section(name, fn):
    try:
        return fn()
    except Exception as exc:
        print("phase7d2-rq3: section %s EXC %s" % (name, exc), flush=True)
        return {"status": "error", "error": "%s: %s" % (
            type(exc).__name__, exc),
            "traceback": traceback.format_exc()[-3000:]}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--mimicry-worker-fixed":
        return _mimicry_worker_fixed(argv[1:])
    t_start = time.monotonic()
    receipt = _new_receipt()
    collected = {}
    splits = {}
    _pending_rc = [1]
    expA_info = {"accepted": False, "promoted_tier1": None,
                 "promoted_tier2": None, "promoted_cal": None,
                 "zeroday_rows": _empty_rows_own(),
                 "new_rows": _empty_rows_own(), "final_kind": "wave0"}
    wave0_cal = _load_cal_json(WAVE0_CAL)
    try:
        receipt["environment"] = {
            "netns_list": rq2._cap_rec(rq2.run_capture(
                ["ip", "netns", "list"], timeout=15,
                log_tag="env-netns")),
            "loader_exists": bool(LOADER.is_file()),
            "tier1_obj_exists": bool(T1_OBJ.is_file()),
            "tier2_obj_exists": bool(T2_OBJ.is_file()),
            "egress_obj_exists": bool(EG_OBJ.is_file()),
            "og_eval_exists": bool(rq2._resolve_binary("c_og_eval").is_file()),
            "forensic_path": FORENSIC_PATH,
            "forensic_exists": bool(Path(FORENSIC_PATH).exists()),
            "py": PY, "taskset": list(TASKSET),
        }
        tools = {}
        for tname, extra in (("curl", ["--version"]), ("ss", ["-h"]),
                             ("slowhttptest", ["-h"]), ("ab", ["-h"])):
            try:
                tools[tname] = rq2._tool_first_line(tname, extra)
            except Exception as exc:
                tools[tname] = {"path": shutil.which(tname),
                                "error": "%s: %s" % (type(exc).__name__, exc)}
        tools["taskset_path"] = shutil.which("taskset")
        receipt["tools"] = tools
        # ---- Wave0 foundation
        cn0 = _cal_norm(wave0_cal)
        receipt["foundation"]["wave0"] = {
            "tier1": str(WAVE0_T1), "tier1_exists": bool(WAVE0_T1.is_file()),
            "tier1_sha256": _fixture_sha(WAVE0_T1),
            "tier2": str(WAVE0_T2), "tier2_exists": bool(WAVE0_T2.is_file()),
            "tier2_sha256": _fixture_sha(WAVE0_T2),
            "calibration_path": str(WAVE0_CAL),
            "calibration_exists": bool(WAVE0_CAL.is_file()),
            "calibration_sha256": _fixture_sha(WAVE0_CAL),
            "calibration_norm": {k: cn0[k] for k in
                                 ("min_pkts", "thr", "sticky", "other")}}
        wave0_trainer = None
        try:
            wave0_trainer = _trainer_from_csvs(WAVE0_T1, WAVE0_T2, wave0_cal)
            receipt["foundation"]["wave0_trainer"] = {
                "tier1_nodes": int(len(wave0_trainer.tier1_nodes)),
                "expert_nodes": [int(len(wave0_trainer.tier2_by_expert.get(e, [])))
                                 for e in range(3)],
                "min_pkts_to_eval_": int(wave0_trainer.min_pkts_to_eval_),
                "tier2_threshold_": int(wave0_trainer.tier2_threshold_),
                "sticky_weight_": int(wave0_trainer.sticky_weight_),
                "other_weight_": int(wave0_trainer.other_weight_)}
        except Exception as exc:
            receipt["foundation"]["wave0_trainer_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        # ---- FOUNDATION captures
        captures_complete, splits = run_captures_7d2(receipt, collected)
        receipt["foundation"]["splits"] = {
            s: {k: v for k, v in splits[s].items()
                if k not in ("X", "y", "expert_ids", "families",
                             "subgroups", "flow_keys", "window_ids")}
            for s in splits}
        if captures_complete and splits:
            sets, sets_rec, _learner_obj = _build_learner_sets(
                splits, wave0_trainer)
            receipt["foundation"]["learner_sets"] = sets_rec
            # ---- Parity wave0
            par0 = _guard_section("parity-wave0", lambda: _parity_og(
                "wave0", str(WAVE0_T1), str(WAVE0_T2), wave0_trainer,
                wave0_cal, splits["eval"]))
            # ---- ExpA
            expA_res = _guard_section(
                "expA", lambda: _exp7d2_a(sets, wave0_cal))
            if isinstance(expA_res, tuple) and len(expA_res) == 2:
                receipt["exp7d2_a"], expA_info = expA_res
            else:
                receipt["exp7d2_a"] = expA_res
            # ---- Parity wave1
            def _wave1_parity():
                if expA_info.get("accepted") and expA_info.get(
                        "promoted_tier1"):
                    cand_cal = expA_info.get("promoted_cal")
                    tr = _trainer_from_csvs(expA_info["promoted_tier1"],
                                            expA_info["promoted_tier2"],
                                            cand_cal)
                    return _parity_og("wave1_promoted",
                                      expA_info["promoted_tier1"],
                                      expA_info["promoted_tier2"], tr,
                                      cand_cal, splits["eval"])
                out_dir = WORK_DIR / "wave1_out"
                ct1, ct2 = out_dir / "tier1.csv", out_dir / "tier2.csv"
                if ct1.is_file() and ct2.is_file():
                    ccal = _load_cal_json(out_dir / "calibration.json")
                    tr = _trainer_from_csvs(ct1, ct2, ccal)
                    prec = _parity_og("wave1_reject_init", str(ct1),
                                      str(ct2), tr, ccal, splits["eval"])
                    prec["note"] = ("learner rejected/errored; CLI "
                                    "out-dir holds init (wave0) copies")
                    return prec
                return {"label": "wave1", "pass": False, "mismatches": 1,
                        "error": "no Wave1 candidate/export files"}
            par1 = _guard_section("parity-wave1", _wave1_parity)
            total_mism = int(_as_int(_as_dict(par0).get("mismatches"), 0)
                             + _as_int(_as_dict(par1).get("mismatches"), 0))
            receipt["parity"] = {
                "wave0": par0, "wave1": par1,
                "total_mismatches": int(total_mism),
                "pass": bool(_as_dict(par0).get("pass")
                             and _as_dict(par1).get("pass")
                             and total_mism == 0)}
            # ---- ExpB (B0 live, then offline sweeps)
            b_section = {"b0": _guard_section("expB0", _exp7d2_b0)}
            sweeps = _guard_section("expB_sweeps", lambda: _exp7d2_b_sweeps(
                sets, expA_info.get("zeroday_rows") or _empty_rows_own(),
                wave0_trainer))
            if isinstance(sweeps, dict):
                b_section.update(sweeps)
            else:
                b_section["sweeps_error"] = str(sweeps)
            receipt["exp7d2_b"] = b_section
            # ---- ExpC + ExpD
            receipt["exp7d2_c"] = _guard_section(
                "expC", lambda: _exp7d2_c(wave0_cal))
            receipt["exp7d2_d"] = _guard_section(
                "expD", lambda: _exp7d2_d(expA_info, wave0_cal))
            # ---- models saved inventory
            saved = {}
            for base in (MODEL_DIR, WAVE0_DIR):
                if base.is_dir():
                    for p in sorted(base.iterdir()):
                        if p.is_file():
                            saved[str(p)] = {
                                "path": str(p), "exists": bool(p.is_file()),
                                "size_bytes": int(p.stat().st_size),
                                "sha256": _fixture_sha(p)}
            receipt["models_saved"] = {"files": saved,
                                       "promoted_dir": str(MODEL_DIR)}
        else:
            receipt["errors"]["pipeline"] = (
                "captures incomplete/blocked; ExpA-D skipped "
                "(see foundation.capture)")
            for sec in ("exp7d2_a", "exp7d2_b", "exp7d2_c", "exp7d2_d"):
                receipt[sec] = {"status": "blocked_captures_incomplete"}
            receipt["parity"] = {"pass": False, "total_mismatches": 1,
                                 "error": "captures incomplete"}
    except Exception as exc:
        receipt["errors"]["top_error"] = "%s: %s" % (
            type(exc).__name__, exc)
        receipt["errors"]["top_traceback"] = traceback.format_exc()[-4000:]
        print("phase7d2-rq3: TOP ERROR %s: %s"
              % (type(exc).__name__, exc), flush=True)
    finally:
        try:
            rq2.cleanup_all_bg()
        except Exception:
            pass
        try:
            receipt["cleanup"] = {"detach": _safe_detach("detach-final")}
        except Exception as exc:
            receipt["cleanup"] = {"detach_error": "%s: %s" % (
                type(exc).__name__, exc)}
        try:
            receipt["cleanup"]["verify"] = rq2.verify_pins_gone()
        except Exception as exc:
            receipt["cleanup"]["verify_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        try:
            _pending_rc[0] = _finalize_summary(receipt, t_start)
        except Exception as exc:
            receipt["errors"]["finalize_error"] = "%s: %s" % (
                type(exc).__name__, exc)
            _pending_rc[0] = 1
    try:
        write_receipts(receipt)
    except Exception as exc:
        print("phase7d2-rq3: RECEIPT WRITE FAILED %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
        return 1
    print("phase7d2-rq3: status=%s rc=%d receipts=%s"
          % (receipt["summary"].get("status"), _pending_rc[0],
             RECEIPT_JSON), flush=True)
    return _pending_rc[0]


if __name__ == "__main__":
    raise SystemExit(main())