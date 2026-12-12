#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 5 RQ3 orchestrator (Exp5A continual adaptation
+ Exp5B robustness sweeps + Exp5C hot-swap continuity).

Sequence: Wave0 capture (enforce=0, bidir=1, admission=1, min_pkts=5,
capture_horizons=1, ringbuf=0) of train sessions (live benign/flash,
gilbert/ecmp chaos benign with --lan-drop-pct 25, slowheaders -H,
ab http_flood, baseline TLS C2) plus shorter golden held-out captures
(clean/flash/gilbert/ecmp) -> canonical slow_headers->slowloris
downsample -> fit OG-Bidir only -> calibrate on golden+train
combined validation (alpha_fpr=0.05, flow_keys; attacks present)
-> Wave0 degenerate gate (ContinualLearner.verify_baseline;
fatal RuntimeError when pass==False) -> export models/phase5b
wave0_tier1.csv /
wave0_tier2.csv (+ ortho_bidir_* aliases for the Phase-5 parity test)
+ calibration.json {"bidir": {...}} + heldout_flows18.csv (golden rows,
heldout format) + golden_pool.csv / replay_pool.csv (continual format)
-> Wave0 eval (enforce=1 clean + gilbert-chaos FPR/offload/completion/
p95 and seeded og-bench fast/slow) -> Wave1 undefended impact
(slowhttptest -B/-X with concurrent probe-only benign) -> enforcing
zero-day attacks (rudy_B, slowread_X, feedback TLS budget B2) with
og-read-ringbuf JSONL suspect-event capture + concurrent victim
telemetry sampler window (stopped after each attack) merged with
post-attack collect -> OutcomeOracle labelling (per-attack
telemetry incl. window) ->
continual retrain (guarded, taskset-pinned CLI) -> og-hot-swap on
ACCEPT (shadow bank staging, --pace-us 50, promoted_* exports) ->
Wave2 re-tests on the live (possibly hot-swapped) BPF (exact repeats,
B3 near-variant feedback, historical slowheaders, clean, chaos) ->
Exp5B (natural-noise oracle labelling 5B-0; controlled label-flip
eta sweep 5B-1; benign-mimicry poisoning 5B-2; all retrains via the
taskset-pinned continual CLI on capped pools) -> Exp5C (20s sustained
traffic x10 keepalive sockets with 5 timed hot-swaps vs a no-swap
detach/reattach baseline).

Ringbuf event format (read from data_plane/og_loader.c
og_ringbuf_cb --out JSONL branch): one JSON object per line with keys
now_ns, src_ip, dst_ip, src_port, dst_port, proto, features[18],
expert_id, active_bank_idx, expert_scores[3], final_verdict,
disagreement_flag. Wave1 labelling consumes exactly those fields
(features/expert_id/flow tuple). Capture consumers use --out-csv
(header feat_0..feat_17, 45B pattern). NOTE: --out opens in append
mode in the loader, so the events file is unlinked before each
consumer start.

Continual CLI form: control_plane/ has no __init__.py at authoring
time, so run_continual_cli chooses at runtime: -m
control_plane.continual_learner when control_plane/__init__.py
exists, else the direct script path control_plane/continual_learner.py
(both with cwd=REPO). Subcommand/flags verified against
continual_learner.py argparse (retrain --pool-csv --golden-csv
--replay-csv --mode --alpha-canary --alpha-chaos --min-replay-recall
--seed --out-dir --init-tier1 --init-tier2 --init-calibration).

Bank tracking: og-attach writes cfg.active_bank_idx=0 (loader
defaults) and this orchestrator also re-applies bank=0 via
og-set-config after every attach, so attach always loads the staged
model into bank 0. state["active_bank"] starts at 0 on attach and is
updated only from a successful og-hot-swap JSON new_bank; every
transition is recorded in receipt state.bank_transitions.

Failure policy: setup/attach/Wave0 capture (incl. ringbuf consumer)/
Wave0 train+calibrate failures are fatal (status=error, teardown in
finally, receipts written, then raised). Wave0-eval, Wave1
session/retrain/hot-swap, Wave2, Exp5B and Exp5C failures are
recorded in the receipt and collection continues (hot-swap failure
leaves Wave2 on the previous bank). CLI retrain timeout (180s in the
Exp5B sweeps, 600s for the single Wave1 retrain) is recorded as a
wave error, not raised.

Helpers are copy-adapted from experiments/run_phase45b_reality.py
(run/run_capture, loader/og_loader alias, og_attach frag/lan/
threshold kwargs, og_set_config, _check_stats fatal/recorded,
stats_delta + stats_bad handling, session_agents, run_chaos/
_require_chaos_ok, start/finish_netns_cmd externals, rotate_thread,
c2 helpers, ringbuf-consumer capture lifecycle, seeded og-bench,
teardown verify) and run_phase45a_verify.py (hping/nmap version
probes only; no hping/nmap sessions this phase). This module imports
neither.

Receipts: docs/receipts/phase5b-rq3-eval.json and
docs/receipts/phase5b-rq3-summary.txt (phase="phase5b-rq3").
Internal WORK (/tmp/og_phase5rq3) is unchanged.
"""

import csv
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import textwrap
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "control_plane"))
import continual_learner as cl  # noqa: E402
import ortho_trainer as ot  # noqa: E402
import victim_telemetry as vt  # noqa: E402

VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_phase5rq3")
MODELS_DIR = REPO / "models" / "phase5b"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
CHAOS_SCRIPT = REPO / "testbed" / "chaos_profiles.sh"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase5b-rq3-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase5b-rq3-summary.txt"
C2_STATS_PATH = "/tmp/og_testbed/c2_stats.json"
TASKSET = ["taskset", "-c", "12-15"]

VICTIM_IP = "10.10.2.2"
SRC_NORMAL = "10.10.1.2"
SEED = "42"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

BENCH_REPEATS = 100000
BENCH_TRIALS = 5
ALPHA_FPR = 0.05
ROTATE_INTERVAL_S = 2.0
SWEEP_POOL_CAP = 3000
SWEEP_REPLAY_CAP = 6000
SWEEP_WAVES = 10
ETA_VALUES = (0.0, 0.05, 0.10, 0.15, 0.20)
POISON_FRACTIONS = (0.10, 0.25, 0.40, 0.60)

OG_STATS_KEYS = [
    "rx_pkts", "bypass_pkts", "admission_syn_filtered",
    "admission_admitted", "flow_creates", "suspect_promotions",
    "suspect_hits", "unique_flows_eval", "unique_flows_flagged",
    "flow_flag_latched", "tier1_fast_pass", "tier1_fast_drop",
    "tier1_escalate_t2", "tier2_execs", "tier2_pass", "tier2_drop",
    "tail_call_failures", "ringbuf_emitted",
    "ringbuf_cooldown_suppressed", "ringbuf_rate_limited",
    "ringbuf_reserve_failed", "lan_reply_updates",
    "sub_threshold_pass",
    "ipv4_frag_pkts", "ipv4_frag_dropped", "lan_reply_dropped_asym",
]
OG_COUNTER_SUBSET = [
    "tier1_fast_pass", "tier1_escalate_t2", "tier2_execs",
    "sub_threshold_pass", "lan_reply_updates", "ringbuf_emitted",
    "ipv4_frag_dropped", "admission_syn_filtered",
]
NETNS_CMDS = ("attach", "detach", "og-attach", "og-detach")

RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with SKB/generic XDP attached in og_mid; no "
    "line-rate or native-XDP claim is made from these results."
)

_ACTIVE_ROTATION_STOPS = []


def _num(v):
    return "%g" % float(v)


def _as_int(v, default=0):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _as_float(v, default=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _rate(num, den):
    den = float(den)
    return (float(num) / den) if den > 0 else 0.0


def _as_dict(v):
    return v if isinstance(v, dict) else {}


def _fmt(v):
    if isinstance(v, bool):
        return str(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return "%.4f" % v
    if v is None:
        return "None"
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True)
    return str(v)


def _tail(text, n=2000):
    return (text or "")[-n:]


def _timeout_text(v):
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="ignore")
    return str(v)


def run(cmd, timeout=120, workdir=None):
    return subprocess.run([str(c) for c in cmd], capture_output=True,
                          text=True, timeout=timeout, cwd=workdir)


def run_capture(cmd, timeout=120, workdir=None):
    """run() that converts TimeoutExpired into a recorded result."""
    try:
        res = run(cmd, timeout=timeout, workdir=workdir)
        return {"rc": int(res.returncode), "stdout": res.stdout or "",
                "stderr": res.stderr or "", "timeout": False}
    except subprocess.TimeoutExpired as exc:
        return {"rc": None, "stdout": _timeout_text(exc.stdout),
                "stderr": _timeout_text(exc.stderr), "timeout": True}


def loader(*args, timeout=60):
    cmd = [str(LOADER)] + [str(a) for a in args]
    if args and str(args[0]) in NETNS_CMDS:
        cmd += ["--netns", "og_mid"]
    return run(cmd, timeout=timeout)


og_loader = loader


def parse_json_lastline(text):
    if text is None or not str(text).strip():
        raise ValueError("empty stdout")
    lines = [ln.strip() for ln in str(text).splitlines() if ln.strip()]
    try:
        obj = json.loads(lines[-1])
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    obj = json.loads(str(text).strip())
    if not isinstance(obj, dict):
        raise ValueError("stdout JSON is not an object")
    return obj


def agent_in_att(script, args):
    # Absolute script paths (e.g. WORK/keepalive_agent.py generated
    # by the orchestrator) are used as-is; relative paths are
    # resolved against REPO (session_agents historic behaviour).
    script_path = (str(script) if Path(script).is_absolute()
                   else str(REPO / script))
    return ["ip", "netns", "exec", "og_att", VENV_PY,
            script_path] + [str(a) for a in args]


def session_agents(specs, duration):
    """specs: list of (stem, rel_script, args). Returns agents/rc/stderr."""
    procs = []
    for stem, script, sargs in specs:
        proc = subprocess.Popen(
            agent_in_att(script, sargs), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        procs.append((stem, proc))
    agents, agent_rc, stderr_tail = {}, {}, {}
    wait_timeout = float(duration) + 60.0
    for stem, proc in procs:
        try:
            out, err = proc.communicate(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    out, err = proc.communicate(timeout=10)
                except Exception:
                    out, err = "", "timeout-expired; killed"
        agent_rc[stem] = proc.returncode
        stderr_tail[stem] = (err or "")[-2000:]
        try:
            agents[stem] = parse_json_lastline(out)
        except ValueError as exc:
            agents[stem] = {"_parse_error": str(exc),
                            "_stdout_tail": (out or "")[-2000:]}
    return {"agents": agents, "agent_rc": agent_rc,
            "stderr_tail": stderr_tail}


def benign_args(duration, concurrency, source_ip, probe_only=False,
                probe_interval=None):
    """benign_traffic.py args (--source-ip singular; 45B pattern)."""
    args = ["--target", VICTIM_IP, "--duration", _num(duration),
            "--concurrency", str(int(concurrency)),
            "--source-ip", source_ip, "--seed", SEED]
    if probe_only:
        args.append("--probe-only")
    if probe_interval is not None:
        args += ["--probe-interval", _num(probe_interval)]
    return args


def multi_args(duration, concurrency=8, flash=False, noise=False,
               probe_only=False, source_ips="10.10.1.2,10.10.1.3"):
    """live_multi_benign.py args (--source-ips plural, verified CLI)."""
    args = ["--duration", _num(duration), "--target", VICTIM_IP,
            "--source-ips", source_ips, "--seed", SEED,
            "--concurrency", str(int(concurrency))]
    if flash:
        args.append("--flash")
    if noise:
        args.append("--noise")
    if probe_only:
        args.append("--probe-only")
    return args


def tls_args(mode, duration, clients):
    return ["--mode", mode, "--duration", _num(duration),
            "--clients", str(int(clients)), "--target", VICTIM_IP,
            "--source-ip", SRC_NORMAL, "--seed", SEED]


def feedback_args(budget, duration=12, probe_duration=2, candidates=5,
                  count=4):
    """live_feedback_attacker.py args (verified CLI flags)."""
    return ["--budget", budget, "--duration", _num(duration),
            "--probe-duration", _num(probe_duration),
            "--candidates", str(int(candidates)),
            "--count", str(int(count)),
            "--target", VICTIM_IP, "--source-ip", SRC_NORMAL,
            "--seed", SEED]


def probe_spec(duration):
    return ("probe", "attack_engine/benign_traffic.py",
            benign_args(duration, 1, SRC_NORMAL, probe_only=True,
                        probe_interval=1.0))


def probe_success_from(probe):
    """benign_traffic.py probe-only success: http_200/flow attempts."""
    probe = _as_dict(probe)
    return _rate(probe.get("http_200", 0), probe.get("flows_attempted", 0))


def multi_summary(agent):
    """live_multi_benign.py actual keys (completion_rate, p95_ms)."""
    a = _as_dict(agent)
    return {
        "flows_attempted": a.get("flows_attempted"),
        "flows_completed": a.get("flows_completed"),
        "completion_rate": a.get("completion_rate"),
        "p95_ms": a.get("p95_ms"),
        "median_ms": a.get("median_ms"),
        "http_errors": a.get("http_errors"),
        "latency_sample_count": a.get("latency_sample_count"),
        "probe_success": a.get("probe_success"),
        "flash_ab": a.get("flash_ab"),
    }


def feedback_summary(agent):
    """live_feedback_attacker.py keys (asr_live top-level or live.*)."""
    a = _as_dict(agent)
    live = _as_dict(a.get("live"))
    return {
        "asr_live": a.get("asr_live", live.get("asr_live")),
        "theta": a.get("theta"),
        "probe": a.get("probe"),
        "live": a.get("live"),
        "effective_beacons_per_sec": a.get(
            "effective_beacons_per_sec", live.get("effective_beacons_per_sec")),
        "bandwidth_overhead_pct": a.get(
            "bandwidth_overhead_pct", live.get("overhead_pct")),
    }


# Copy-adapted from run_phase45b_reality.py SET_CONFIG_FLAGS.
SET_CONFIG_FLAGS = [
    ("enforce", "--enforce"), ("bidir", "--bidir"), ("bank", "--bank"),
    ("salt", "--salt"), ("ringbuf", "--ringbuf"), ("rate", "--rate"),
    ("burst", "--burst"), ("cooldown_ms", "--cooldown-ms"),
    ("force_t2", "--force-t2"), ("admission", "--admission"),
    ("sticky_weight_x10", "--sticky-weight-x10"),
    ("tier2_threshold", "--tier2-threshold"),
    ("capture_horizons", "--capture-horizons"),
    ("min_pkts", "--min-pkts"),
    ("frag_policy", "--frag-policy"),
    ("lan_drop_pct", "--lan-drop-pct"),
    ("victim_ip", "--victim-ip"),
]


def og_set_config(**flags):
    args = []
    for key, flag in SET_CONFIG_FLAGS:
        if key in flags and flags[key] is not None:
            args += [flag, str(flags[key])]
    res = og_loader("og-set-config", PIN_DIR, *args, timeout=60)
    if res.returncode != 0:
        raise RuntimeError("og-set-config failed rc=%d args=%s: %s"
                           % (res.returncode, args,
                              (res.stderr or "")[-2000:]))
    return res


def og_clear_state():
    res = og_loader("og-clear-state", PIN_DIR, timeout=120)
    if res.returncode != 0:
        raise RuntimeError("og-clear-state failed rc=%d: %s"
                           % (res.returncode, (res.stderr or "")[-2000:]))
    try:
        return parse_json_lastline(res.stdout)
    except ValueError:
        return {"_stdout_tail": (res.stdout or "")[-500:]}


def og_attach(enforce=0, bidir=0, victim_ip="10.10.2.2",
              frag_policy=None, lan_drop_pct=None, admission=1,
              min_pkts=5, ringbuf=0, force_t2=0,
              tier1_model=None, tier2_model=None,
              tier2_threshold=None, sticky_weight_x10=None,
              capture_horizons=None):
    """og-attach copy-adapted from run_phase45b_reality.py (45A
    pattern extended with tier2_threshold / sticky_weight_x10 /
    capture_horizons kwargs; tier1_model/tier2_model load bank 0 --
    the loader cfg default active_bank_idx=0)."""
    args = ["og-attach", WAN_IF, LAN_IF, str(TIER1_OBJ), str(TIER2_OBJ),
            str(LAN_OBJ), PIN_DIR, "--enforce", str(int(enforce)),
            "--bidir", str(int(bidir)), "--ringbuf", str(int(ringbuf)),
            "--force-t2", str(int(force_t2)),
            "--victim-ip", str(victim_ip),
            "--admission", str(int(admission)),
            "--min-pkts", str(int(min_pkts))]
    if frag_policy is not None:
        args += ["--frag-policy", str(int(frag_policy))]
    if lan_drop_pct is not None:
        args += ["--lan-drop-pct", str(int(lan_drop_pct))]
    if tier2_threshold is not None:
        args += ["--tier2-threshold", str(int(tier2_threshold))]
    if sticky_weight_x10 is not None:
        args += ["--sticky-weight-x10", str(int(sticky_weight_x10))]
    if capture_horizons is not None:
        args += ["--capture-horizons", str(int(capture_horizons))]
    if tier1_model:
        args += ["--tier1-model", str(tier1_model)]
    if tier2_model:
        args += ["--tier2-model", str(tier2_model)]
    return og_loader(*args, timeout=180)


def og_detach():
    return og_loader("og-detach", WAN_IF, LAN_IF, PIN_DIR, timeout=60)


def _stats_snapshot(kind="og"):
    res = og_loader("og-stats", PIN_DIR, timeout=30)
    if res.returncode != 0:
        return {"_rc": res.returncode,
                "_stderr_tail": (res.stderr or "")[-2000:]}
    try:
        return parse_json_lastline(res.stdout)
    except ValueError as exc:
        return {"_rc": res.returncode, "_parse_error": str(exc),
                "_stdout_tail": (res.stdout or "")[-2000:]}


def og_stats():
    return _stats_snapshot("og")


def _check_stats(snap, label, fatal=True, errors=None):
    """45B _check_stats: raises when fatal=True (capture/setup snaps);
    fatal=False records into errors and returns snap unchanged."""
    if "_rc" in _as_dict(snap):
        msg = "stats snapshot failed label=%s: %s" % (label, str(snap)[:1000])
        if fatal:
            raise RuntimeError(msg)
        if errors is not None:
            errors.append(msg)
    return snap


def stats_delta(before, after, keys):
    before = _as_dict(before)
    after = _as_dict(after)
    return {k: _as_int(after.get(k, 0)) - _as_int(before.get(k, 0))
            for k in keys}


def og_dump(table, out_path):
    return og_loader("og-dump-flows", PIN_DIR, "--table", table,
                     str(out_path), timeout=120)


def read_dump_rows(csv_path):
    path = Path(csv_path)
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def dump_counts(rows):
    verdict1 = sum(1 for r in rows if _as_int(r.get("verdict", 0)) == 1)
    return {"total": len(rows), "verdict1": int(verdict1)}


def read_c2_stats():
    try:
        with open(C2_STATS_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {"total": 0, "valid": 0, "invalid": 0, "received_seqs": []}


def c2_valid_delta(before, after):
    return (_as_int(after.get("valid", 0))
            - _as_int(before.get("valid", 0)))


def _bpffs_fstype():
    try:
        res = run(["findmnt", "-n", "-o", "FSTYPE", "/sys/fs/bpf"],
                  timeout=30)
    except Exception:
        return ""
    text = (res.stdout or "").strip()
    return text.splitlines()[0].strip() if text else ""


def ensure_bpffs_host():
    if _bpffs_fstype() != "bpf":
        try:
            run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], timeout=30)
        except Exception:
            pass
    fstype = _bpffs_fstype()
    return {"mounted": fstype == "bpf", "fstype": fstype}


def median_iqr(values):
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return (None, None, [])
    med = float(statistics.median(vals))
    if len(vals) >= 2:
        q = statistics.quantiles(vals, n=4, method="inclusive")
        iqr = float(q[2] - q[0])
    else:
        iqr = None
    return (med, iqr, vals)


def bench_trials(cmd, trials=BENCH_TRIALS):
    """45B bench_trials: per-trial kernel/wall medians plus
    tier1_fast_pass / tier2_execs counter medians."""
    kernel_vals, wall_vals, parsed, rcs = [], [], [], []
    fast_vals, t2_vals = [], []
    for _ in range(trials):
        res = run(cmd, timeout=600)
        rcs.append(int(res.returncode))
        try:
            obj = parse_json_lastline(res.stdout)
        except ValueError as exc:
            obj = {"_parse_error": str(exc),
                   "_stdout_tail": (res.stdout or "")[-1000:],
                   "_stderr_tail": (res.stderr or "")[-2000:]}
        parsed.append(obj)
        for vals, key in ((kernel_vals, "kernel_duration_ns_per_pkt"),
                          (wall_vals, "wall_ns_per_pkt")):
            v = obj.get(key)
            if key == "wall_ns_per_pkt" and v is None:
                v = obj.get("duration_ns_per_pkt")
            try:
                vals.append(float(v) if v is not None else None)
            except (TypeError, ValueError):
                vals.append(None)
        if "tier1_fast_pass" in obj:
            fast_vals.append(_as_int(obj.get("tier1_fast_pass")))
        if "tier2_execs" in obj:
            t2_vals.append(_as_int(obj.get("tier2_execs")))
    kmed, kiqr, kvals = median_iqr(kernel_vals)
    wmed, wiqr, wvals = median_iqr(wall_vals)
    fmed, _fiqr, _fvals = median_iqr([float(v) for v in fast_vals])
    tmed, _tiqr, _tvals = median_iqr([float(v) for v in t2_vals])
    return {"trials": parsed, "rcs": rcs,
            "kernel_median_ns": kmed, "kernel_iqr_ns": kiqr,
            "kernel_trials_ns": kvals,
            "wall_median_ns": wmed, "wall_iqr_ns": wiqr,
            "wall_trials_ns": wvals,
            "tier1_fast_pass_trials": fast_vals,
            "tier1_fast_pass_median": fmed,
            "tier2_execs_trials": t2_vals,
            "tier2_execs_median": tmed}


def run_chaos(args, timeout=60):
    cap = run_capture(["bash", str(CHAOS_SCRIPT)]
                      + [str(a) for a in args], timeout=timeout)
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"]),
            "stderr_tail": _tail(cap["stderr"])}


def _require_chaos_ok(rec, what):
    if _as_int(_as_dict(rec).get("rc", -1)) != 0 or _as_dict(rec).get("timeout"):
        raise RuntimeError("chaos %s failed: %s" % (what, str(rec)[:1000]))
    return rec


def _tool_version(name):
    """First non-empty version line (45B pattern)."""
    path = shutil.which(name)
    if not path:
        return {"path": None, "version": None}
    attempts = {"tcpreplay": [["--version"]],
                "hping3": [["--version"], ["-v"]],
                "nmap": [["--version"]],
                "ab": [["-V"]],
                "slowhttptest": [["-h"]]}.get(name, [["--version"]])
    version = None
    for extra in attempts:
        try:
            res = run([name] + extra, timeout=30)
        except Exception:
            continue
        for src in (res.stdout or "", res.stderr or ""):
            for line in src.splitlines():
                if line.strip():
                    version = line.strip()
                    break
            if version:
                break
        if version:
            break
    return {"path": path, "version": version}


def start_netns_cmd(cmd_list):
    """Start an external tool in og_att (Popen, own process group)."""
    cmd = ["ip", "netns", "exec", "og_att"] + [str(c) for c in cmd_list]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    return {"proc": proc, "cmd": cmd}


def finish_netns_cmd(handle, name, label, timeout=120):
    """Wait up to timeout seconds; SIGTERM the process group on expiry."""
    proc = handle["proc"]
    start = time.monotonic()
    timed_out = False
    try:
        out, err = proc.communicate(timeout=float(timeout))
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", "timeout-expired; killed"
    return {"name": name, "label": label, "rc": proc.returncode,
            "stdout_tail": _tail(out, 4000),
            "stderr_tail": _tail(err, 4000),
            "duration_s": float(time.monotonic() - start),
            "timeout": bool(timed_out), "cmd": handle["cmd"]}


def run_netns_cmd(name, label, cmd_list, duration=None, timeout=120):
    """Blocking external-tool runner in og_att (45B pattern)."""
    handle = start_netns_cmd(cmd_list)
    rec = finish_netns_cmd(handle, name, label, timeout=timeout)
    rec["requested_duration_s"] = (None if duration is None
                                   else float(duration))
    rec["stderr_tail"] = _tail(rec["stderr_tail"])
    return rec


def rotate_thread(interval_s=ROTATE_INTERVAL_S):
    """Background og-rotate-cms thread (45B pattern). Unused this
    phase (admission=1 throughout) but kept copy-adapted."""
    successes, errors = [], []
    stop_event = threading.Event()

    def rotator():
        while not stop_event.wait(float(interval_s)):
            try:
                rres = og_loader("og-rotate-cms", PIN_DIR, timeout=30)
            except Exception as exc:
                errors.append("%s: %s" % (type(exc).__name__, exc))
                continue
            if rres.returncode != 0:
                errors.append(_tail(rres.stderr))
                continue
            try:
                successes.append(parse_json_lastline(rres.stdout))
            except ValueError as exc:
                errors.append(str(exc))

    thread = threading.Thread(target=rotator, daemon=True)
    thread.start()

    def stop_fn():
        stop_event.set()
        thread.join(timeout=10)
        try:
            _ACTIVE_ROTATION_STOPS.remove(stop_fn)
        except ValueError:
            pass
        return {"rotations_done": int(len(successes)),
                "errors": list(errors),
                "thread_alive": bool(thread.is_alive())}

    _ACTIVE_ROTATION_STOPS.append(stop_fn)
    return stop_fn, successes, errors


# ---------------------------------------------------------------------
# Rows helpers (45B capture rows -> continual learner format)
# ---------------------------------------------------------------------

def flow_key_of_row(row):
    row = _as_dict(row)
    return (str(row.get("src_ip", "")),
            _as_int(row.get("src_port", 0)),
            str(row.get("dst_ip", "")),
            _as_int(row.get("dst_port", 0)),
            _as_int(row.get("proto", 0)))


def rows_to_X(rows):
    """X/expert_ids from feat_N capture columns (45B rows_to_X)."""
    X = np.zeros((len(rows), 18), dtype=np.int64)
    expert = np.zeros((len(rows),), dtype=np.int64)
    for i, r in enumerate(rows):
        r = _as_dict(r)
        for j, name in enumerate(ot.FEATURE_NAMES):
            X[i, j] = _as_int(r.get("feat_%d" % j, r.get(name, 0)))
        expert[i] = _as_int(r.get("expert_id", 0))
    return X, expert


def rows_to_continual_dict(rows, family="", y=0):
    """Capture rows (dicts from the ringbuf CSV consumer) ->
    continual format {X, y, families, expert_ids, flow_keys} with
    the session family/label applied to every row."""
    rows = list(rows or [])
    X, expert = rows_to_X(rows)
    return {"X": X,
            "y": np.array([int(y)] * len(rows), dtype=np.int64),
            "families": [str(family)] * len(rows),
            "expert_ids": expert,
            "flow_keys": [flow_key_of_row(r) for r in rows]}


def _copy_continual(d):
    d = _as_dict(d)
    X = np.asarray(d.get("X"), dtype=np.int64)
    X = X.reshape(-1, 18).copy() if X.size else np.empty(
        (0, 18), dtype=np.int64)
    y = np.asarray(d.get("y"), dtype=np.int64).reshape(-1).copy()
    n = int(len(y))
    fams = (list(d.get("families") or []) + [""] * n)[:n]
    exp = d.get("expert_ids")
    expert = (np.zeros((n,), dtype=np.int64) if exp is None else
              np.asarray(exp, dtype=np.int64).reshape(-1).copy())
    expert = np.resize(expert, n)
    keys = list(d.get("flow_keys") or [])
    flow_keys = [keys[i] if i < len(keys) else ("", i, "", 0, 0)
                 for i in range(n)]
    return {"X": X, "y": y, "families": [str(f) for f in fams],
            "expert_ids": expert, "flow_keys": list(flow_keys)}


def _concat_continual(parts):
    parts = [_copy_continual(p) for p in parts]
    if not parts:
        return {"X": np.empty((0, 18), dtype=np.int64),
                "y": np.empty((0,), dtype=np.int64), "families": [],
                "expert_ids": np.empty((0,), dtype=np.int64),
                "flow_keys": []}
    return {
        "X": np.concatenate([p["X"] for p in parts], axis=0),
        "y": np.concatenate([p["y"] for p in parts], axis=0),
        "families": [f for p in parts for f in p["families"]],
        "expert_ids": np.concatenate(
            [p["expert_ids"] for p in parts], axis=0),
        "flow_keys": [k for p in parts for k in p["flow_keys"]],
    }


def _subset_continual(d, idxs):
    d = _copy_continual(d)
    idx = [int(i) for i in idxs]
    if not idx:
        return {"X": np.empty((0, 18), dtype=np.int64),
                "y": np.empty((0,), dtype=np.int64), "families": [],
                "expert_ids": np.empty((0,), dtype=np.int64),
                "flow_keys": []}
    return {"X": d["X"][idx], "y": d["y"][idx],
            "families": [d["families"][i] for i in idx],
            "expert_ids": d["expert_ids"][idx],
            "flow_keys": [d["flow_keys"][i] for i in idx]}


def _cap_continual(d, cap, seed):
    d = _copy_continual(d)
    n = int(len(d["y"]))
    if n <= int(cap):
        return d
    rng = np.random.default_rng(int(seed))
    idx = sorted(rng.choice(n, size=int(cap), replace=False).tolist())
    return _subset_continual(d, idx)


def _flip_labels(d, eta, seed):
    """Controlled label flips at rate eta (deterministic seeded;
    Exp5B-1 equivalent of oracle noise, applied by the orchestrator
    to a pool copy). Returns (copied dict, flips int)."""
    out = _copy_continual(d)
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


def write_pool_csv(path, rows_dict):
    """continual_learner.write_rows_csv(path, X, y, families,
    expert_ids, flow_keys) -- positional, per the final API."""
    d = _copy_continual(rows_dict)
    cl.write_rows_csv(str(path), d["X"], d["y"], d["families"],
                      d["expert_ids"], d["flow_keys"])
    return str(path)


def continual_counts(d):
    d = _copy_continual(d)
    per_family = {}
    for f in d["families"]:
        per_family[str(f)] = per_family.get(str(f), 0) + 1
    return {"total": int(len(d["y"])),
            "benign": int((d["y"] == 0).sum()),
            "attack": int((d["y"] == 1).sum()),
            "per_family": {k: int(v) for k, v in
                           sorted(per_family.items())}}


def run_continual_cli(pool_csv, golden_csv, replay_csv, mode, out_dir,
                      init_tier1=None, init_tier2=None,
                      init_calibration=None, alpha_canary=0.05,
                      alpha_chaos=0.08, min_replay_recall=0.75,
                      seed=42, timeout=180):
    """Taskset-pinned continual retrain. Module form chosen at
    runtime from the presence of control_plane/__init__.py
    (-m control_plane.continual_learner, cwd=REPO) else the direct
    script path. Parses the last-line JSON report; a timeout or
    unparseable stdout is recorded, never raised."""
    if (REPO / "control_plane" / "__init__.py").exists():
        base = TASKSET + [VENV_PY, "-m", "control_plane.continual_learner",
                          "retrain"]
        module_form = "-m control_plane.continual_learner"
    else:
        base = TASKSET + [VENV_PY,
                          str(REPO / "control_plane" / "continual_learner.py"),
                          "retrain"]
        module_form = "direct script control_plane/continual_learner.py"
    cmd = base + ["--pool-csv", str(pool_csv),
                  "--golden-csv", str(golden_csv),
                  "--replay-csv", str(replay_csv),
                  "--mode", str(mode),
                  "--alpha-canary", _num(alpha_canary),
                  "--alpha-chaos", _num(alpha_chaos),
                  "--min-replay-recall", _num(min_replay_recall),
                  "--seed", str(int(seed)),
                  "--out-dir", str(out_dir)]
    if init_tier1:
        cmd += ["--init-tier1", str(init_tier1)]
    if init_tier2:
        cmd += ["--init-tier2", str(init_tier2)]
    if init_calibration:
        cmd += ["--init-calibration", str(init_calibration)]
    t0 = time.monotonic()
    cap = run_capture(cmd, timeout=float(timeout), workdir=str(REPO))
    wall_s = float(time.monotonic() - t0)
    report = {}
    try:
        report = parse_json_lastline(cap["stdout"])
    except ValueError as exc:
        report = {"_parse_error": str(exc)}
    return {"report": report, "rc": cap["rc"], "timeout": cap["timeout"],
            "cmd": [str(c) for c in cmd], "module_form": module_form,
            "wall_s": wall_s,
            "stdout_tail": _tail(cap["stdout"]),
            "stderr_tail": _tail(cap["stderr"])}


def hot_swap(shadow_bank, tier1_csv, tier2_csv, thr, sticky, salt,
             pace_us=50):
    """og-hot-swap host-direct (the loader() alias appends --netns
    only for NETNS_CMDS, which excludes og-hot-swap; call the LOADER
    path directly anyway so no --netns can ever leak in). Flags
    verified in og_loader.c og_cmd_og_hot_swap: --shadow-bank,
    --tier1, --tier2, --tier2-thr, --sticky-weight (NOT -x10),
    --new-salt, --pace-us. Success JSON keys: old_bank, new_bank,
    tier1_nodes_written, tier2_nodes_written, pace_us,
    shadow_write_ms, atomic_flip_us."""
    cmd = [str(LOADER), "og-hot-swap", PIN_DIR,
           "--shadow-bank", str(int(shadow_bank)),
           "--tier1", str(tier1_csv), "--tier2", str(tier2_csv),
           "--tier2-thr", str(int(thr)),
           "--sticky-weight", str(int(sticky)),
           "--new-salt", str(int(salt)),
           "--pace-us", str(int(pace_us))]
    cap = run_capture(cmd, timeout=180)
    parsed = {}
    try:
        parsed = parse_json_lastline(cap["stdout"])
    except ValueError as exc:
        parsed = {"_parse_error": str(exc)}
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "cmd": [str(c) for c in cmd], "parsed": parsed,
            "shadow_write_ms": parsed.get("shadow_write_ms"),
            "atomic_flip_us": parsed.get("atomic_flip_us"),
            "stdout_tail": _tail(cap["stdout"]),
            "stderr_tail": _tail(cap["stderr"])}


def collect_telemetry(label):
    """Run victim_telemetry.py inside og_vic (ip netns exec) with
    --out; parse the written file, else stdout JSON last line.
    Failure degrades to {error} in the telemetry dict, recorded."""
    out = WORK / ("telemetry_%s.json" % label)
    cmd = ["ip", "netns", "exec", "og_vic", VENV_PY,
           str(REPO / "control_plane" / "victim_telemetry.py"),
           "--netns", "og_vic", "--out", str(out)]
    t0 = time.monotonic()
    cap = run_capture(cmd, timeout=60)
    duration_ms = float((time.monotonic() - t0) * 1000.0)
    tel = None
    if out.exists():
        try:
            with open(out, encoding="utf-8") as fh:
                tel = json.load(fh)
        except (OSError, ValueError):
            tel = None
    if not isinstance(tel, dict):
        try:
            tel = parse_json_lastline(cap["stdout"])
        except ValueError:
            tel = None
    if not isinstance(tel, dict):
        tel = {"error": "telemetry collect failed rc=%s timeout=%s"
                        % (cap["rc"], cap["timeout"])}
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "duration_ms": duration_ms, "path": str(out),
            "telemetry": tel, "stdout_tail": _tail(cap["stdout"]),
            "stderr_tail": _tail(cap["stderr"])}


def telemetry_summary(tel):
    tel = _as_dict(tel)
    ns = _as_dict(tel.get("nginx_status"))
    acc = tel.get("access") if isinstance(tel.get("access"), dict) else {}
    by_status = _as_dict(acc.get("by_status"))
    return {"active": ns.get("active"), "reading": ns.get("reading"),
            "writing": ns.get("writing"), "waiting": ns.get("waiting"),
            "nginx_error": ns.get("error"),
            "by_status": by_status,
            "access_error": acc.get("error") if isinstance(acc, dict) else None,
            "error_log": tel.get("error_log"),
            "sockets_count": _as_dict(tel.get("sockets")).get("count"),
            "c2_stats": tel.get("c2_stats"),
            "error": tel.get("error")}


def _start_sampler(label):
    """Concurrent victim telemetry sampler (Phase 5B): poll
    victim_telemetry.py in og_vic on the sampler thread via an
    injected sampler_fn (each poll writes WORK/tel_<label>_<n>.json
    and loads it, falling back to stdout last-line JSON; failures
    return {} and are recorded in the handle's error list)."""
    errors = []
    counter = [0]

    def sampler_fn(netns="og_vic"):
        n = counter[0]
        counter[0] += 1
        out = WORK / ("tel_%s_%d.json" % (label, n))
        cmd = ["ip", "netns", "exec", "og_vic", VENV_PY,
               str(REPO / "control_plane" / "victim_telemetry.py"),
               "--netns", "og_vic", "--out", str(out)]
        cap = run_capture(cmd, timeout=30)
        tel = None
        if out.exists():
            try:
                with open(out, encoding="utf-8") as fh:
                    tel = json.load(fh)
            except (OSError, ValueError):
                tel = None
        if not isinstance(tel, dict):
            try:
                tel = parse_json_lastline(cap["stdout"])
            except ValueError:
                tel = None
        if not isinstance(tel, dict):
            errors.append("sampler poll tel_%s_%d failed rc=%s timeout=%s"
                          % (label, n, cap["rc"], cap["timeout"]))
            return {}
        return tel

    handle = vt.VictimTelemetrySampler(
        sampler_fn=sampler_fn, interval=0.75).start()
    handle._og_sampler_errors = errors
    handle._og_sampler_label = label
    return handle


def _stop_sampler(handle, label):
    """Stop a _start_sampler handle; return its window summary dict
    (peak_*, window_408/499, window_c2_delta, samples, ...) plus the
    recorded poll errors under "errors"."""
    if handle is None:
        return {}
    errors = list(getattr(handle, "_og_sampler_errors", []) or [])
    try:
        summary = handle.stop()
    except Exception as exc:
        errors.append("sampler stop %s: %s: %s"
                      % (label, type(exc).__name__, exc))
        summary = {}
    summary = dict(_as_dict(summary))
    if errors:
        summary["errors"] = errors
    return summary


def _sampler_subset(summary):
    s = _as_dict(summary)
    return {"peak_active": s.get("peak_active"),
            "peak_reading": s.get("peak_reading"),
            "window_408": s.get("window_408"),
            "window_499": s.get("window_499"),
            "window_c2_delta": s.get("window_c2_delta"),
            "samples": s.get("samples"),
            "errors": list(s.get("errors") or [])}


# ---------------------------------------------------------------------
# Ringbuf suspect-event consumer (JSONL, enforce mode)
# ---------------------------------------------------------------------

def start_ringbuf_events(label, duration):
    """Start og-read-ringbuf (--out JSONL) host-direct. The loader
    opens --out in append mode, so any stale file is unlinked first.
    Consumer runs for duration+5 seconds (45B capture pattern)."""
    out_path = WORK / ("events_%s.jsonl" % label)
    try:
        out_path.unlink()
    except FileNotFoundError:
        pass
    proc = subprocess.Popen(
        [str(LOADER), "og-read-ringbuf", PIN_DIR,
         "--duration", str(float(duration) + 5),
         "--out", str(out_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    return {"label": label, "proc": proc, "out_path": str(out_path),
            "duration": float(duration),
            "consumer_duration_s": float(duration) + 5}


def finish_ringbuf_events(handle):
    """communicate() up to duration+120s (SIGTERM group pattern),
    then parse JSONL lines into event dicts. rc!=0 with no events
    file is recorded as error (capture-fatal pattern; Wave1/5B
    callers record and continue)."""
    proc = handle["proc"]
    out_path = Path(handle["out_path"])
    timed_out = False
    try:
        out, err = proc.communicate(
            timeout=float(handle["duration"]) + 120)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", "timeout-expired; killed"
    events, parse_errors = [], []
    if out_path.exists():
        with open(out_path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError as exc:
                    parse_errors.append(str(exc))
                    continue
                if isinstance(obj, dict):
                    events.append(obj)
    rec = {"rc": int(proc.returncode) if proc.returncode is not None else None,
           "timeout": bool(timed_out), "out_path": str(out_path),
           "events": events, "events_captured": int(len(events)),
           "parse_errors": parse_errors[:20],
           "stdout_tail": _tail(out), "stderr_tail": _tail(err)}
    if rec["rc"] != 0 and not out_path.exists():
        rec["error"] = ("og-read-ringbuf consumer failed rc=%s and no "
                        "events file: %s" % (rec["rc"], _tail(err)))
    return rec


def read_ringbuf_events(label, duration):
    """Blocking variant: start consumer, wait it out, parse events.
    Returns {events, rc, tail...} (see finish_ringbuf_events)."""
    return finish_ringbuf_events(start_ringbuf_events(label, duration))


def event_features(event):
    """18 features from a ringbuf JSONL event (features list) with
    feat_N dict fallback (CSV-shaped events)."""
    ev = _as_dict(event)
    feats = ev.get("features")
    if isinstance(feats, (list, tuple)) and len(feats) >= 18:
        return [_as_int(v) for v in feats[:18]]
    return [_as_int(ev.get("feat_%d" % i, 0)) for i in range(18)]


def labeled_events_to_continual(events, oracle_labels, attack=""):
    """Accepted (non-ABSTAIN) labelled events -> continual rows.
    Family rules (Wave1): label1 by dst_port (9443 tls_c2_zd,
    otherwise slow_zd), label0 benign_normal. flow_key from the
    event tuple."""
    X, y, fams, exps, keys = [], [], [], [], []
    labels = list(oracle_labels or [])
    for i, ev in enumerate(list(events or [])):
        if i >= len(labels):
            break
        lab = _as_dict(labels[i]).get("label")
        if lab == "ABSTAIN" or lab is None:
            continue
        ev = _as_dict(ev)
        label = int(lab)
        dst_port = _as_int(ev.get("dst_port", 0))
        if label == 1:
            fam = "tls_c2_zd" if dst_port == 9443 else "slow_zd"
        else:
            fam = "benign_normal"
        X.append(event_features(ev))
        y.append(label)
        fams.append(fam)
        exps.append(_as_int(ev.get("expert_id", 0)))
        keys.append((str(ev.get("src_ip", "")),
                     _as_int(ev.get("src_port", 0)),
                     str(ev.get("dst_ip", "")),
                     dst_port, _as_int(ev.get("proto", 0))))
    n = len(y)
    return {"X": np.asarray(X, dtype=np.int64).reshape(-1, 18),
            "y": np.asarray(y, dtype=np.int64),
            "families": fams,
            "expert_ids": np.asarray(exps, dtype=np.int64),
            "flow_keys": keys, "_attack": attack, "_accepted": int(n)}


def strip_private(d):
    return {k: v for k, v in _as_dict(d).items() if not k.startswith("_")}


# ---------------------------------------------------------------------
# Capture session (45B capture_session_like4B, fatal semantics)
# ---------------------------------------------------------------------

def capture_session(label, family, y, run_fn, duration, heldout=False):
    """Ringbuf CSV consumer capture. Fatal: consumer rc!=0/missing
    CSV, consumer timeout, agent rc!=0, or 0 rows."""
    og_clear_state()
    sub = "heldout" if heldout else "train"
    cap_csv = WORK / ("cap_%s_%s.csv" % (sub, label))
    consumer = subprocess.Popen(
        [str(LOADER), "og-read-ringbuf", PIN_DIR,
         "--duration", str(duration + 5),
         "--out-csv", str(cap_csv)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    try:
        result = run_fn()
    except Exception:
        try:
            consumer.terminate()
        except Exception:
            pass
        try:
            consumer.communicate(timeout=10)
        except Exception:
            try:
                consumer.kill()
            except Exception:
                pass
        raise
    try:
        consumer_out, consumer_err = consumer.communicate(
            timeout=duration + 120)
    except subprocess.TimeoutExpired:
        consumer.terminate()
        try:
            c_out, c_err = consumer.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            consumer.kill()
            try:
                c_out, c_err = consumer.communicate(timeout=10)
            except Exception:
                c_out, c_err = "", "timeout-expired; killed"
        raise RuntimeError(
            "og-read-ringbuf consumer timeout for %s (heldout=%s): %s"
            % (label, heldout, (c_err or "")[-2000:]))
    if consumer.returncode != 0 or not cap_csv.exists():
        raise RuntimeError(
            "og-read-ringbuf consumer failed for %s (heldout=%s) rc=%s "
            "cap_exists=%s: %s"
            % (label, heldout, consumer.returncode, cap_csv.exists(),
               (consumer_err or "")[-2000:]))
    with open(cap_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    agent_rc = result.get("agent_rc") if isinstance(result, dict) else None
    if agent_rc is not None and int(agent_rc) != 0:
        raise RuntimeError(
            "capture agent failed for %s (heldout=%s) rc=%s rows=%d: %s"
            % (label, heldout, agent_rc, len(rows),
               (result.get("stderr_tail") or "")[-2000:]))
    if len(rows) == 0:
        raise RuntimeError(
            "capture produced 0 rows for %s (heldout=%s) agent_rc=%s "
            "external=%s" % (label, heldout, agent_rc,
                             str(result.get("external"))[:1000]))
    return {"label": label, "family": family, "y": int(y),
            "agent": result.get("agent"),
            "agent_rc": agent_rc,
            "stderr_tail": result.get("stderr_tail"),
            "external": result.get("external"),
            "consumer": {"rc": int(consumer.returncode),
                         "stdout_tail": (consumer_out or "")[-2000:],
                         "stderr_tail": (consumer_err or "")[-2000:]},
            "cap_csv": str(cap_csv),
            "rows": rows, "rows_count": len(rows)}


def calibration_entry(trainer, calib):
    """Slim calibration dict (45B pattern)."""
    src = _as_dict(trainer.calibration_) or _as_dict(calib)
    return {
        "min_pkts_to_eval": _as_int(src.get(
            "min_pkts_to_eval", getattr(trainer, "min_pkts_to_eval_", 4))),
        "tier2_vote_threshold": _as_int(src.get(
            "tier2_vote_threshold",
            getattr(trainer, "tier2_threshold_", 0))),
        "sticky_weight_x10": _as_int(src.get("sticky_weight_x10", 20)),
        "tier1_p_ben": _as_float(src.get("tier1_p_ben", 0.0)),
        "tier1_p_atk": _as_float(src.get("tier1_p_atk", 0.0)),
        "feasible_tier1": bool(src.get("feasible_tier1", False)),
        "feasible_tier2": bool(src.get("feasible_tier2", False)),
    }


def heldout_subgroup_fprs(trainer, Xuse, yuse, families, expert_ids,
                          flow_keys, subgroup_names):
    """Flow-grouped first-evaluated subgroup FPRs (45B pattern)."""
    groups = {}
    for i, k in enumerate(flow_keys):
        groups.setdefault(str(k), []).append(i)
    out = {}
    for fam in subgroup_names:
        out[fam] = {"evaluated": 0, "flagged": 0, "fpr": 0.0}
    min_pkts = int(getattr(trainer, "min_pkts_to_eval_", 4))
    for idxs in groups.values():
        best = None
        for i in idxs:
            if int(Xuse[i, 0]) >= min_pkts and (
                    best is None or int(Xuse[i, 0]) < int(Xuse[best, 0])):
                best = i
        if best is None:
            continue
        fam = str(families[best])
        if fam not in out or int(yuse[best]) != 0:
            continue
        _t1, fin, _w, _d = trainer.predict_cascade(
            Xuse[best], int(expert_ids[best]))
        out[fam]["evaluated"] += 1
        if int(fin) == 1:
            out[fam]["flagged"] += 1
    for fam in subgroup_names:
        ev = int(out[fam]["evaluated"])
        out[fam]["fpr"] = _rate(out[fam]["flagged"], ev)
    return out


def cascade_accuracy(trainer, Xuse, yuse, expuse):
    if len(yuse) == 0:
        return 0.0
    correct = 0
    for i in range(len(yuse)):
        _t1, fin, _w, _d = trainer.predict_cascade(
            Xuse[i], int(expuse[i]))
        if int(fin) == int(yuse[i]):
            correct += 1
    return correct / float(len(yuse))



def og_eval_window(label, tag, specs=None, duration=15, externals=None,
                   track_c2=False, clear=True):
    """One OG eval window (45B eval_window OG branch): optional clear
    (recorded, not fatal), stats snaps (fatal=False recorded),
    externals first, session_agents, c2 delta if tracked, combined
    dump counts, latched detection + offload. stats_bad zeroes the
    delta and nulls detection/offload."""
    errors = []
    if clear:
        try:
            og_clear_state()
        except Exception as exc:
            errors.append("og-clear-state: %s: %s"
                          % (type(exc).__name__, exc))
    before = og_stats()
    _check_stats(before, "%s:%s:before" % (tag, label),
                 fatal=False, errors=errors)
    c2_before = read_c2_stats() if track_c2 else None
    handles = []
    for ename, elabel, cmd_list, etimeout in (externals or []):
        handles.append((ename, elabel,
                        start_netns_cmd(cmd_list), etimeout))
    sess = None
    if specs:
        sess = session_agents(specs, duration)
    ext_recs = {}
    for ename, elabel, handle, etimeout in handles:
        ext_recs[elabel] = finish_netns_cmd(handle, ename, elabel,
                                            timeout=etimeout)
    after = og_stats()
    _check_stats(after, "%s:%s:after" % (tag, label),
                 fatal=False, errors=errors)
    stats_bad = bool("_rc" in _as_dict(before) or "_rc" in _as_dict(after))
    delta = ({k: 0 for k in OG_STATS_KEYS} if stats_bad
             else stats_delta(before, after, OG_STATS_KEYS))
    dump_path = WORK / ("phase5_%s_%s.csv" % (tag, label))
    dres = og_dump("combined", dump_path)
    counts = {"total": 0, "verdict1": 0}
    dump_error = None
    if dres.returncode != 0:
        dump_error = (dres.stderr or "")[-2000:]
    else:
        counts = dump_counts(read_dump_rows(dump_path))
    denom = (delta.get("tier1_fast_pass", 0)
             + delta.get("tier1_escalate_t2", 0))
    out = {
        "label": label, "tag": tag,
        "agents": (sess or {}).get("agents", {}),
        "agent_rc": (sess or {}).get("agent_rc", {}),
        "stderr_tail": (sess or {}).get("stderr_tail", {}),
        "externals": ext_recs,
        "stats_delta": delta,
        "stats_before_rc": _as_dict(before).get("_rc"),
        "stats_after_rc": _as_dict(after).get("_rc"),
        "stats_errors": errors,
        "clear_errors": errors,
        "dump_rc": int(dres.returncode), "dump_error": dump_error,
        "dump_counts": counts,
        "dump_detection_rate": _rate(counts.get("verdict1", 0),
                                     counts.get("total", 0)),
        "latched_eval_delta": (None if stats_bad else int(
            delta.get("unique_flows_eval", 0))),
        "latched_flagged_delta": (None if stats_bad else int(
            delta.get("unique_flows_flagged", 0))),
        "stats_snapshot_failed": stats_bad,
        "detection_latched": (
            _rate(delta.get("unique_flows_flagged", 0),
                  delta.get("unique_flows_eval", 0))
            if not stats_bad else None),
        "offload": _rate(delta.get("tier1_fast_pass", 0), denom)
                   if not stats_bad else None,
        "og_counters_delta": (None if stats_bad else
                              {k: int(delta.get(k, 0))
                               for k in OG_COUNTER_SUBSET}),
        "dropped_pkts_delta": (
            int(delta.get("tier2_drop", 0))
            + int(delta.get("tier1_fast_drop", 0))
            if not stats_bad else None),
        "ringbuf_emitted_delta": (
            int(delta.get("ringbuf_emitted", 0))
            if not stats_bad else None),
    }
    if track_c2:
        out["c2_valid_delta"] = int(c2_valid_delta(
            c2_before, read_c2_stats()))
    return out


def _advance_replay(replay_cur, pool_wave, new_rows_used, wave,
                    cap=SWEEP_REPLAY_CAP):
    """Orchestrator mirror of the learner replay update: append the
    used new rows (count from the CLI report new_rows_used, seeded
    subsample of the wave pool), then cap at the sweep replay cap
    (seeded subsample) so sweep retrains stay bounded. The learner
    CLI replay is internal to each call; this is the cross-wave
    replay carried by the orchestrator (documented in Definitions)."""
    replay_cur = _copy_continual(replay_cur)
    pool_wave = _copy_continual(pool_wave)
    k = int(new_rows_used or 0)
    k = max(0, min(k, int(len(pool_wave["y"]))))
    if k > 0:
        rng = np.random.default_rng(7000 + int(wave))
        idx = sorted(rng.choice(int(len(pool_wave["y"])), size=k,
                                 replace=False).tolist())
        merged = _concat_continual(
            [replay_cur, _subset_continual(pool_wave, idx)])
    else:
        merged = replay_cur
    if len(merged["y"]) > int(cap):
        rng = np.random.default_rng(8000 + int(wave))
        idx = sorted(rng.choice(int(len(merged["y"])), size=int(cap),
                                 replace=False).tolist())
        merged = _subset_continual(merged, idx)
    return merged


def _load_calib_bidir(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if isinstance(data, dict) and isinstance(data.get("bidir"), dict):
        return data["bidir"]
    return data if isinstance(data, dict) else {}


def eval_model_csvs(tier1_csv, tier2_csv, calib, rows_dict, want_label=1):
    """Flow-grouped first-evaluated recall of exported model CSVs on
    continual rows (learner evaluate() semantics: pkt >= min_pkts
    gate, predict_cascade_nodes, first snapshot per flow)."""
    d = _copy_continual(rows_dict)
    tier1_nodes = ot.load_tier1_nodes(str(tier1_csv))
    tier2_nodes = ot.load_tier2_nodes(str(tier2_csv))
    cfg = _as_dict(calib)
    min_pkts = _as_int(cfg.get("min_pkts_to_eval", 5), 5)
    sticky = _as_int(cfg.get("sticky_weight_x10", 20), 20)
    thr = _as_int(cfg.get("tier2_vote_threshold", 0), 0)
    groups = {}
    for i, k in enumerate(d["flow_keys"]):
        groups.setdefault(str(k), []).append(i)
    ev = tp = 0
    for idxs in groups.values():
        best = None
        for i in idxs:
            if int(d["X"][i, 0]) >= min_pkts and (
                    best is None or int(d["X"][i, 0]) < int(d["X"][best, 0])):
                best = i
        if best is None or int(d["y"][best]) != int(want_label):
            continue
        ev += 1
        if int(d["X"][best, 0]) < min_pkts:
            pred = 0
        else:
            pred = int(ot.predict_cascade_nodes(
                tier1_nodes, tier2_nodes, d["X"][best],
                int(d["expert_ids"][best]), sticky, thr)[1])
        if pred == int(want_label):
            tp += 1
    return {"evaluated": int(ev), "tp": int(tp),
            "recall": _rate(tp, ev) if ev else None,
            "min_pkts_to_eval": int(min_pkts),
            "sticky_weight_x10": int(sticky),
            "tier2_vote_threshold": int(thr)}


def run_wave_sequence(prefix, mode, pool_builder, golden_csv,
                      replay_init, init_tier1, init_tier2,
                      init_calibration, waves=SWEEP_WAVES, timeout=180):
    """Sequential continual CLI waves with orchestrator-carried
    replay. pool_builder(wave) -> continual dict. ACCEPT adopts the
    out-dir models as the next wave init and advances replay via
    _advance_replay; REJECT_ROLLBACK keeps replay/init; CLI error/
    timeout is recorded (decision ERROR) and the sequence continues
    with unchanged replay/init."""
    replay_cur = _cap_continual(replay_init, SWEEP_REPLAY_CAP, seed=2002)
    replay_csv = WORK / ("%s_replay.csv" % prefix)
    write_pool_csv(replay_csv, replay_cur)
    cur_t1 = None if init_tier1 is None else str(init_tier1)
    cur_t2 = None if init_tier2 is None else str(init_tier2)
    cur_cal = None if init_calibration is None else str(init_calibration)
    wave_recs, decisions = [], []
    rollbacks = errors = 0
    for wave in range(1, int(waves) + 1):
        pool = pool_builder(wave)
        pool_csv = WORK / ("%s_pool.csv" % prefix)
        write_pool_csv(pool_csv, pool)
        out_dir = WORK / ("%s_out_w%d" % (prefix, wave))
        rec = run_continual_cli(
            str(pool_csv), str(golden_csv), str(replay_csv), mode,
            str(out_dir), init_tier1=cur_t1, init_tier2=cur_t2,
            init_calibration=cur_cal, timeout=float(timeout))
        report = _as_dict(rec.get("report"))
        decision = report.get("decision") or "ERROR"
        if rec.get("rc") != 0 or rec.get("timeout"):
            decision = "ERROR"
        entry = {
            "wave": int(wave), "decision": decision,
            "rc": rec.get("rc"), "timeout": rec.get("timeout"),
            "module_form": rec.get("module_form"),
            "cmd": rec.get("cmd"), "wall_s": rec.get("wall_s"),
            "golden_normal_fpr": report.get("golden_normal_fpr"),
            "golden_chaos_fpr": report.get("golden_chaos_fpr"),
            "replay_recall": report.get("replay_recall"),
            "failed_guards": report.get("failed_guards"),
            "guards_checked": report.get("guards_checked"),
            "retrain_ms": report.get("retrain_ms"),
            "canary_ms": report.get("canary_ms"),
            "train_rows": report.get("train_rows"),
            "new_rows_used": report.get("new_rows_used"),
            "replay_rows_after_report": report.get("replay_rows_after"),
            "tier1_nodes": report.get("tier1_nodes"),
            "expert_nodes": report.get("expert_nodes"),
            "calibration": report.get("calibration"),
            "pool_rows": int(len(_as_dict(pool).get("y", []))),
            "pool_counts": continual_counts(pool),
            "report_parse_error": report.get("_parse_error"),
            "stderr_tail": rec.get("stderr_tail"),
            "out_dir": str(out_dir),
        }
        if decision == "ACCEPT":
            cur_t1 = str(out_dir / "tier1.csv")
            cur_t2 = str(out_dir / "tier2.csv")
            cur_cal = str(out_dir / "calibration.json")
            replay_cur = _advance_replay(
                replay_cur, pool, report.get("new_rows_used", 0), wave)
            write_pool_csv(replay_csv, replay_cur)
        elif decision == "REJECT_ROLLBACK":
            rollbacks += 1
        else:
            errors += 1
        entry["replay_rows_orchestrator"] = int(len(replay_cur["y"]))
        entry["cur_tier1"] = cur_t1
        entry["cur_tier2"] = cur_t2
        entry["cur_calibration"] = cur_cal
        decisions.append(decision)
        wave_recs.append(entry)
    return {"mode": mode, "prefix": prefix, "waves": wave_recs,
            "decisions": decisions, "rollbacks": int(rollbacks),
            "errors": int(errors),
            "accepts": int(decisions.count("ACCEPT")),
            "final_tier1": cur_t1, "final_tier2": cur_t2,
            "final_calibration": cur_cal,
            "replay_csv": str(replay_csv),
            "replay_rows_final": int(len(replay_cur["y"])),
            "replay_final": replay_cur}


def _wave_entry(seq, wave):
    for w in _as_dict(seq).get("waves", []) or []:
        if _as_int(_as_dict(w).get("wave")) == int(wave):
            return _as_dict(w)
    return {}


def _seq_wave10_metrics(seq):
    w10 = _wave_entry(seq, 10)
    return {"wave10_decision": w10.get("decision"),
            "wave10_golden_normal_fpr": w10.get("golden_normal_fpr"),
            "wave10_golden_chaos_fpr": w10.get("golden_chaos_fpr"),
            "wave10_replay_recall": w10.get("replay_recall"),
            "decisions": list(_as_dict(seq).get("decisions", [])),
            "rollbacks": _as_dict(seq).get("rollbacks"),
            "errors": _as_dict(seq).get("errors"),
            "accepts": _as_dict(seq).get("accepts")}


# ---------------------------------------------------------------------
# Exp5C keepalive sockets (generated agent in og_att, Phase 5B)
# ---------------------------------------------------------------------

KEEPALIVE_AGENT_CODE = textwrap.dedent('''
    # Generated by run_phase5_rq3.py as WORK/keepalive_agent.py and
    # run inside og_att via agent_in_att; self-terminates at
    # --duration and writes its JSON result to --out.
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
        req = ("GET /api/small HTTP/1.1" + crlf + "Host: " + args.target + crlf + crlf).encode()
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
            time.sleep(1.0)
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
                  "source_ip": args.source_ip, "path": "/api/small",
                  "duration_s": float(args.duration)}
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, sort_keys=True)
            fh.write(chr(10))
        print(json.dumps(result, sort_keys=True))

    if __name__ == "__main__":
        main()
''')


def _write_keepalive_agent():
    """Write the generated keepalive agent to WORK (absolute path,
    passed through agent_in_att/session_agents unchanged)."""
    path = WORK / "keepalive_agent.py"
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(KEEPALIVE_AGENT_CODE)
    return path


def start_keepalive(duration_s, sock_count=10, label="exp5c"):
    """Start the generated keepalive agent in og_att (10 sockets
    bound to the att source IP, GET /api/small every 1s). The agent
    self-terminates at duration_s and writes JSON to --out; this
    returns a Popen handle for finish_keepalive (the multi-traffic
    proc and timed swaps run concurrently in exp5c_run)."""
    script = _write_keepalive_agent()
    out_path = WORK / ("keepalive_%s.json" % label)
    args = ["--duration", _num(duration_s),
            "--sock-count", str(int(sock_count)),
            "--source-ip", SRC_NORMAL, "--target", VICTIM_IP,
            "--port", "8080", "--out", str(out_path)]
    cmd = agent_in_att(str(script), args)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
    except Exception as exc:
        return {"proc": None, "out_path": str(out_path),
                "script": str(script), "duration_s": float(duration_s),
                "label": label, "cmd": cmd,
                "error": "%s: %s" % (type(exc).__name__, exc)}
    return {"proc": proc, "out_path": str(out_path),
            "script": str(script), "duration_s": float(duration_s),
            "label": label, "cmd": cmd}


def finish_keepalive(handle, timeout_s=30):
    """Wait for the keepalive agent (already self-terminated at its
    duration in the normal exp5c_run flow), then load its JSON from
    --out (fallback stdout last-line). Returns the agent dict shape
    {sock_count, connected, survived, alive, errors, ...}."""
    handle = _as_dict(handle)
    proc = handle.get("proc")
    out_path = Path(handle.get("out_path")
                    or str(WORK / "keepalive_exp5c.json"))
    if proc is None:
        err = handle.get("error") or "keepalive agent not started"
        return {"sock_count": 0, "connected": 0, "survived": 0,
                "alive": [], "errors": [str(err)], "error": str(err)}
    timed_out = False
    try:
        out, err = proc.communicate(timeout=float(timeout_s))
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", "timeout-expired; killed"
    result = None
    if out_path.exists():
        try:
            with open(out_path, encoding="utf-8") as fh:
                result = json.load(fh)
        except (OSError, ValueError):
            result = None
    if not isinstance(result, dict):
        try:
            result = parse_json_lastline(out)
        except ValueError:
            result = None
    if not isinstance(result, dict):
        result = {"sock_count": 0, "connected": 0, "survived": 0,
                  "alive": [],
                  "errors": ["keepalive agent produced no JSON rc=%s "
                             "timeout=%s" % (proc.returncode, timed_out)],
                  "error": "keepalive agent produced no JSON"}
    else:
        result = dict(result)
        result.setdefault("connected", 0)
        result.setdefault("survived", 0)
        result.setdefault("errors", [])
    result["agent_rc"] = proc.returncode
    result["agent_timeout"] = bool(timed_out)
    result["stderr_tail"] = _tail(err)
    result["out_path"] = str(out_path)
    result["script"] = handle.get("script")
    return result


def wave1_attack_session(attack, kind, cmd_list, duration, with_probe,
                         budget=None):
    """One enforcing Wave1 attack: clear state, stats/c2 snaps,
    ringbuf JSONL consumer (duration+10 passed window), concurrent
    victim telemetry sampler started BEFORE the attack and stopped
    AFTER it ends, attack (external slowhttptest + concurrent
    probe, or feedback agent), post-attack victim telemetry collect
    merged with the sampler window (telemetry_for_oracle["window"]),
    c2/stats after, consumer stop+parse. Session failures are
    recorded by the caller; this
    helper always returns a record (consumer terminated on error).
    The full events/telemetry objects ride along under _events /
    _telemetry_obj for labelling and are stripped from the receipt."""
    rec = {"attack": attack, "kind": kind, "duration_s": float(duration),
           "with_probe": bool(with_probe), "budget": budget,
           "errors": []}
    consumer = None
    handle = None
    sampler_handle = None
    try:
        try:
            og_clear_state()
        except Exception as exc:
            rec["errors"].append("og-clear-state: %s: %s"
                                 % (type(exc).__name__, exc))
        before = og_stats()
        _check_stats(before, "wave1:%s:before" % attack,
                     fatal=False, errors=rec["errors"])
        c2_before = read_c2_stats()
        consumer = start_ringbuf_events("wave1_%s" % attack,
                                        float(duration) + 10)
        rec["consumer_duration_s"] = consumer["consumer_duration_s"]
        handle = None
        sess = None
        try:
            sampler_handle = _start_sampler("wave1_%s" % attack)
        except Exception as exc:
            rec["errors"].append("sampler start: %s: %s"
                                 % (type(exc).__name__, exc))
            sampler_handle = None
        if kind == "external":
            handle = start_netns_cmd(cmd_list)
            if with_probe:
                sess = session_agents([probe_spec(duration)], duration)
            rec["external"] = finish_netns_cmd(
                handle, "slowhttptest", attack, timeout=180)
        elif kind == "feedback":
            sess = session_agents(
                [("feedback", "attack_engine/live_feedback_attacker.py",
                  feedback_args(budget, duration=duration,
                                probe_duration=2, candidates=5))],
                duration)
        else:
            raise ValueError("unknown wave1 attack kind: %s" % kind)
        rec["agents"] = (sess or {}).get("agents", {})
        rec["agent_rc"] = (sess or {}).get("agent_rc", {})
        rec["stderr_tail"] = (sess or {}).get("stderr_tail", {})
        sampler_summary = {}
        if sampler_handle is not None:
            sampler_summary = _stop_sampler(
                sampler_handle, "wave1_%s" % attack)
            sampler_handle = None
            rec["sampler_summary"] = _sampler_subset(sampler_summary)
        tel_rec = collect_telemetry("wave1_%s" % attack)
        rec["telemetry_collect"] = {
            "rc": tel_rec["rc"], "timeout": tel_rec["timeout"],
            "duration_ms": tel_rec["duration_ms"],
            "path": tel_rec["path"]}
        telemetry_for_oracle = dict(_as_dict(tel_rec["telemetry"]))
        telemetry_for_oracle["window"] = _as_dict(sampler_summary)
        rec["_telemetry_obj"] = telemetry_for_oracle
        rec["telemetry_summary"] = telemetry_summary(tel_rec["telemetry"])
        c2_after = read_c2_stats()
        rec["c2_valid_delta"] = int(c2_valid_delta(c2_before, c2_after))
        after = og_stats()
        _check_stats(after, "wave1:%s:after" % attack,
                     fatal=False, errors=rec["errors"])
        stats_bad = bool("_rc" in _as_dict(before)
                         or "_rc" in _as_dict(after))
        delta = ({k: 0 for k in OG_STATS_KEYS} if stats_bad
                 else stats_delta(before, after, OG_STATS_KEYS))
        rec["stats_delta"] = delta
        rec["stats_snapshot_failed"] = stats_bad
        rec["ringbuf_emitted_delta"] = (
            int(delta.get("ringbuf_emitted", 0)) if not stats_bad else None)
        rec["detection_latched"] = (
            _rate(delta.get("unique_flows_flagged", 0),
                  delta.get("unique_flows_eval", 0))
            if not stats_bad else None)
        rec["latched_eval_delta"] = (None if stats_bad else int(
            delta.get("unique_flows_eval", 0)))
        rec["latched_flagged_delta"] = (None if stats_bad else int(
            delta.get("unique_flows_flagged", 0)))
        denom = (delta.get("tier1_fast_pass", 0)
                 + delta.get("tier1_escalate_t2", 0))
        rec["offload"] = (_rate(delta.get("tier1_fast_pass", 0), denom)
                          if not stats_bad else None)
        if kind == "external" and with_probe:
            psucc = probe_success_from(rec["agents"].get("probe"))
            rec["probe_success"] = psucc
            rec["asr"] = 1.0 - psucc
        elif kind == "feedback":
            fsum = feedback_summary(rec["agents"].get("feedback"))
            rec["feedback"] = fsum
            rec["asr"] = fsum.get("asr_live")
            rec["probe_success"] = None
        fin = finish_ringbuf_events(consumer)
        consumer = None
        rec["events_captured"] = fin["events_captured"]
        _cons = strip_private(fin)
        _cons.pop("events", None)
        rec["consumer"] = _cons
        rec["_events"] = fin["events"]
        if fin.get("error"):
            rec["errors"].append(fin["error"])
    except Exception as exc:
        rec["errors"].append("%s: %s" % (type(exc).__name__, exc))
        if sampler_handle is not None:
            try:
                _ss = _stop_sampler(sampler_handle,
                                    "wave1_%s" % attack)
                rec["sampler_summary"] = _sampler_subset(_ss)
                if _as_dict(rec.get("_telemetry_obj")):
                    rec["_telemetry_obj"] = dict(
                        _as_dict(rec.get("_telemetry_obj")))
                    rec["_telemetry_obj"]["window"] = _as_dict(_ss)
            except Exception:
                pass
            sampler_handle = None
        if handle is not None:
            try:
                rec["external"] = finish_netns_cmd(
                    handle, "slowhttptest", attack, timeout=30)
            except Exception:
                pass
        if consumer is not None:
            try:
                fin = finish_ringbuf_events(consumer)
                rec["events_captured"] = fin["events_captured"]
                _cons = strip_private(fin)
                _cons.pop("events", None)
                rec["consumer"] = _cons
                rec["_events"] = fin["events"]
            except Exception as exc2:
                rec["errors"].append("consumer finish: %s: %s"
                                     % (type(exc2).__name__, exc2))
    rec.setdefault("_events", [])
    rec.setdefault("_telemetry_obj", {})
    rec.setdefault("sampler_summary", _sampler_subset({}))
    return rec


def main():
    receipt = {
        "phase": "phase5b-rq3",
        "wave0_gate": {},
        "wave1_ringbuf_config": {},
        "environment": {"uname": "", "python_executable": VENV_PY,
                        "disclaimer": RULE9_DISCLAIMER,
                        "taskset": list(TASKSET), "work_dir": str(WORK),
                        "models_dir": str(MODELS_DIR)},
        "status": "success",
        "tools": {},
        "dataset": {},
        "models": {},
        "calibration": {},
        "calibration_subgroups": {},
        "wave0": {},
        "exp5a": {},
        "exp5b": {},
        "exp5c": {},
    }
    state = {"attached": None, "active_bank": 0, "model_kind": None,
             "bank_transitions": []}
    error = None
    calib_wave0 = {}
    final_kind = "wave0"

    def detach_current(fatal=True):
        cur = state["attached"]
        if cur == "og":
            res = og_detach()
            if fatal and res.returncode != 0:
                raise RuntimeError("og-detach failed rc=%d: %s"
                                   % (res.returncode,
                                      (res.stderr or "")[-2000:]))
            state["attached"] = None
            return {"stack": "og", "rc": int(res.returncode),
                    "stderr_tail": _tail(res.stderr)}
        return {"stack": None, "rc": None}

    def attach_model(name, tier1_path, tier2_path, calib, enforce=1,
                     ringbuf=0, capture_horizons=0, admission=1):
        """Attach OG with a staged model pair (loader bank 0), then
        re-apply enforce/bidir/admission/ringbuf/bank=0/threshold/
        sticky/min_pkts/capture_horizons via og-set-config (45B
        attach_defense pattern). Records the bank-0 reset."""
        detach_rec = detach_current(fatal=True)
        cfg = _as_dict(calib)
        kwargs = {"enforce": int(enforce), "bidir": 1,
                  "victim_ip": VICTIM_IP, "admission": int(admission),
                  "min_pkts": _as_int(cfg.get("min_pkts_to_eval", 5), 5),
                  "ringbuf": int(ringbuf), "force_t2": 0,
                  "tier1_model": str(tier1_path),
                  "tier2_model": str(tier2_path),
                  "tier2_threshold": _as_int(
                      cfg.get("tier2_vote_threshold", 0), 0),
                  "sticky_weight_x10": _as_int(
                      cfg.get("sticky_weight_x10", 20), 20),
                  "capture_horizons": int(capture_horizons)}
        res = og_attach(**kwargs)
        rec = {"model_kind": name, "detach_before": detach_rec,
               "rc": int(res.returncode),
               "stderr_tail": _tail(res.stderr),
               "kwargs": {k: (None if v is None else str(v))
                          for k, v in sorted(kwargs.items())},
               "tier1_model": str(tier1_path),
               "tier2_model": str(tier2_path)}
        try:
            rec["parsed"] = parse_json_lastline(res.stdout)
        except ValueError as exc:
            rec["parsed"] = {"_parse_error": str(exc),
                             "_stdout_tail": _tail(res.stdout, 1000)}
        if res.returncode != 0:
            raise RuntimeError("%s og-attach failed rc=%d: %s"
                               % (name, res.returncode,
                                  (res.stderr or "")[-2000:]))
        state["attached"] = "og"
        state["active_bank"] = 0
        state["model_kind"] = name
        state["bank_transitions"].append(
            {"event": "attach", "model_kind": name, "active_bank": 0,
             "note": "og-attach cfg default active_bank_idx=0, "
                     "re-applied via og-set-config bank=0"})
        set_kwargs = {"enforce": int(enforce), "bidir": 1,
                      "admission": int(admission), "force_t2": 0,
                      "ringbuf": int(ringbuf), "bank": 0,
                      "sticky_weight_x10": _as_int(
                          cfg.get("sticky_weight_x10", 20), 20),
                      "tier2_threshold": _as_int(
                          cfg.get("tier2_vote_threshold", 0), 0),
                      "min_pkts": _as_int(cfg.get("min_pkts_to_eval", 5), 5),
                      "capture_horizons": int(capture_horizons)}
        og_set_config(**set_kwargs)
        rec["set_config_kwargs"] = {k: str(v) for k, v in
                                    sorted(set_kwargs.items())}
        return rec

    try:
        uname_res = run(["uname", "-a"], timeout=30)
        receipt["environment"]["uname"] = (uname_res.stdout or "").strip()
        for tool_name, tool_cmd in (("nproc", ["nproc"]),
                                    ("taskset_pc_self",
                                     ["taskset", "-pc", str(os.getpid())])):
            try:
                tres = run(tool_cmd, timeout=30)
                receipt["environment"][tool_name] = {
                    "rc": int(tres.returncode),
                    "stdout": (tres.stdout or "").strip(),
                    "stderr_tail": _tail(tres.stderr)}
            except Exception as exc:
                receipt["environment"][tool_name] = {
                    "error": "%s: %s" % (type(exc).__name__, exc)}
        WORK.mkdir(parents=True, exist_ok=True)
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        for required in [LOADER, TIER1_OBJ, TIER2_OBJ, LAN_OBJ,
                         SETUP_SCRIPT, TEARDOWN_SCRIPT, CHAOS_SCRIPT,
                         REPO / "control_plane" / "ortho_trainer.py",
                         REPO / "control_plane" / "continual_learner.py",
                         REPO / "control_plane" / "victim_telemetry.py"]:
            if not Path(required).exists():
                raise RuntimeError("preflight missing file: %s" % required)
        receipt["tools"] = {
            name: _tool_version(name)
            for name in ("tcpreplay", "hping3", "nmap", "ab",
                         "slowhttptest")}
        receipt["bpffs"] = ensure_bpffs_host()
        if not receipt["bpffs"]["mounted"]:
            raise RuntimeError("bpffs not mounted on host: %s"
                               % receipt["bpffs"])
        setup_res = run(["bash", str(SETUP_SCRIPT)], timeout=600)
        receipt["setup_log_tail"] = _tail(setup_res.stdout, 4000)
        receipt["setup_stderr_tail"] = _tail(setup_res.stderr)
        if setup_res.returncode != 0:
            raise RuntimeError("setup_testbed failed rc=%d: %s"
                               % (setup_res.returncode,
                                  (setup_res.stderr or "")[-2000:]))

        # ---- Wave0 capture attach (enforce=0, victim default) ----
        attach_res = og_attach(enforce=0, bidir=1, admission=1,
                               min_pkts=5, ringbuf=0, force_t2=0)
        receipt["wave0"] = {}
        receipt["wave0"]["attach_capture_rc"] = int(attach_res.returncode)
        receipt["wave0"]["attach_capture_stderr_tail"] = _tail(
            attach_res.stderr)
        try:
            receipt["wave0"]["attach_capture"] = parse_json_lastline(
                attach_res.stdout)
        except ValueError as exc:
            receipt["wave0"]["attach_capture"] = {"_parse_error": str(exc)}
        if attach_res.returncode != 0:
            raise RuntimeError("og-attach (capture) failed rc=%d: %s"
                               % (attach_res.returncode,
                                  (attach_res.stderr or "")[-2000:]))
        state["attached"] = "og"
        state["active_bank"] = 0
        state["model_kind"] = "capture-none"
        og_set_config(enforce=0, bidir=1, admission=1, force_t2=0,
                      ringbuf=0, capture_horizons=1, min_pkts=5)

        def agent_run(label, script, args, duration):
            sess = session_agents([(label, script, args)], duration)
            return {"agent_rc": sess["agent_rc"].get(label),
                    "agent": sess["agents"].get(label),
                    "stderr_tail": sess["stderr_tail"].get(label),
                    "external": None}

        def external_run(name, label, cmd_list, duration, timeout):
            rec = run_netns_cmd(name, label, cmd_list,
                                duration=duration, timeout=timeout)
            return {"agent_rc": None, "agent": None,
                    "stderr_tail": rec.get("stderr_tail"),
                    "external": rec}

        def chaos_capture(label, family, y, profile, run_fn, duration,
                          heldout=False):
            apply_res = _require_chaos_ok(run_chaos(["apply", profile]),
                                          "apply %s" % profile)
            chaos_rec = {"profile": profile, "apply": apply_res}
            try:
                og_set_config(lan_drop_pct=25)
                chaos_rec["lan_drop_pct_set"] = 25
                sess = capture_session(label, family, y, run_fn,
                                       duration, heldout=heldout)
                return sess, chaos_rec
            finally:
                chaos_rec["clear"] = _require_chaos_ok(
                    run_chaos(["clear"]), "clear %s" % profile)
                try:
                    og_set_config(lan_drop_pct=0)
                    chaos_rec["lan_drop_pct_restored"] = 0
                except Exception as exc:
                    chaos_rec["lan_restore_error"] = "%s: %s" % (
                        type(exc).__name__, exc)

        # ---- Wave0 train captures ----
        train_sessions = {}
        train_sessions["live_clean"] = capture_session(
            "live_clean", "benign_normal", 0,
            lambda: agent_run("live_clean",
                              "attack_engine/live_multi_benign.py",
                              multi_args(20, concurrency=8), 20), 20)
        train_sessions["live_flash"] = capture_session(
            "live_flash", "benign_flash", 0,
            lambda: agent_run("live_flash",
                              "attack_engine/live_multi_benign.py",
                              multi_args(20, concurrency=8, flash=True,
                                         noise=True), 20), 20)
        _sess, _chaos = chaos_capture(
            "chaos_gilbert", "benign_chaos", 0, "gilbert_burst",
            lambda: agent_run("chaos_gilbert",
                              "attack_engine/live_multi_benign.py",
                              multi_args(20, concurrency=8), 20), 20)
        train_sessions["chaos_gilbert"] = _sess
        train_sessions["chaos_gilbert"]["chaos"] = _chaos
        _sess, _chaos = chaos_capture(
            "chaos_ecmp", "benign_chaos", 0, "ecmp_reorder",
            lambda: agent_run("chaos_ecmp",
                              "attack_engine/live_multi_benign.py",
                              multi_args(20, concurrency=8), 20), 20)
        train_sessions["chaos_ecmp"] = _sess
        train_sessions["chaos_ecmp"]["chaos"] = _chaos
        train_sessions["slowheaders"] = capture_session(
            "slowheaders", "slow_headers", 1,
            lambda: external_run(
                "slowhttptest", "slowheaders",
                ["slowhttptest", "-H", "-c", "150", "-i", "2", "-l", "15",
                 "-u", "http://10.10.2.2:8080/"], 20, 90), 20)
        train_sessions["ab_flood"] = capture_session(
            "ab_flood", "http_flood", 1,
            lambda: external_run(
                "ab", "ab_flood",
                # Phase 5B: flood targets /assets/large.bin, not
                # /api/small — the Phase-5 training flood was the
                # identical ab->/api/small profile as benign Flash
                # Crowd, capping pooled replay recall at ~0.37
                # (per-family: ab 0.312 vs slow 1.000 / tls 0.743).
                ["ab", "-n", "3000", "-c", "20", "-s", "2",
                 "http://10.10.2.2:8080/assets/large.bin"], 20, 180), 20)
        train_sessions["tls_base"] = capture_session(
            "tls_base", "tls_c2", 1,
            lambda: agent_run("tls_base",
                              "attack_engine/attack_tls_c2.py",
                              tls_args("baseline", 20, 4), 20), 20)

        # ---- Golden held-out captures (shorter) ----
        golden_sessions = {}
        golden_sessions["golden_clean"] = capture_session(
            "golden_clean", "benign_normal", 0,
            lambda: agent_run("golden_clean",
                              "attack_engine/live_multi_benign.py",
                              multi_args(10, concurrency=4), 10),
            10, heldout=True)
        golden_sessions["golden_flash"] = capture_session(
            "golden_flash", "benign_flash", 0,
            lambda: agent_run("golden_flash",
                              "attack_engine/live_multi_benign.py",
                              multi_args(10, concurrency=4, flash=True), 10),
            10, heldout=True)
        _sess, _chaos = chaos_capture(
            "golden_chaos_gilbert", "benign_chaos", 0, "gilbert_burst",
            lambda: agent_run("golden_chaos_gilbert",
                              "attack_engine/live_multi_benign.py",
                              multi_args(10, concurrency=4), 10),
            10, heldout=True)
        golden_sessions["golden_chaos_gilbert"] = _sess
        golden_sessions["golden_chaos_gilbert"]["chaos"] = _chaos
        _sess, _chaos = chaos_capture(
            "golden_chaos_ecmp", "benign_chaos", 0, "ecmp_reorder",
            lambda: agent_run("golden_chaos_ecmp",
                              "attack_engine/live_multi_benign.py",
                              multi_args(10, concurrency=4), 10),
            10, heldout=True)
        golden_sessions["golden_chaos_ecmp"] = _sess
        golden_sessions["golden_chaos_ecmp"]["chaos"] = _chaos

        receipt["wave0"]["detach_capture"] = detach_current(fatal=True)

        train_order = list(train_sessions.keys())
        golden_order = list(golden_sessions.keys())

        def receipt_session(sess):
            return {k: v for k, v in sess.items() if k != "rows"}

        def dataset_counts(sessions, order):
            per_label = {k: int(sessions[k]["rows_count"]) for k in order}
            per_family, benign, attack = {}, 0, 0
            for k in order:
                fam = str(sessions[k]["family"])
                per_family[fam] = per_family.get(fam, 0) + int(
                    sessions[k]["rows_count"])
                if int(sessions[k]["y"]) == 0:
                    benign += int(sessions[k]["rows_count"])
                else:
                    attack += int(sessions[k]["rows_count"])
            return {"per_label": per_label,
                    "per_family": {k: int(v) for k, v in
                                   sorted(per_family.items())},
                    "benign": int(benign), "attack": int(attack),
                    "total": int(benign + attack)}

        receipt["dataset"] = {
            "train": dataset_counts(train_sessions, train_order),
            "golden": dataset_counts(golden_sessions, golden_order),
            "train_sessions": {k: receipt_session(train_sessions[k])
                               for k in train_order},
            "golden_sessions": {k: receipt_session(golden_sessions[k])
                                for k in golden_order},
        }

        def assemble(sessions, order):
            x_parts, e_parts = [], []
            ys, fams, flow_keys, rows_all = [], [], [], []
            for label in order:
                sess = sessions[label]
                rows = sess["rows"]
                X, expert = rows_to_X(rows)
                x_parts.append(X)
                e_parts.append(expert)
                ys.extend([int(sess["y"])] * len(rows))
                fams.extend([str(sess["family"])] * len(rows))
                for r in rows:
                    flow_keys.append(flow_key_of_row(r))
                    rows_all.append(r)
            if x_parts:
                Xall = np.vstack(x_parts)
                eall = np.concatenate(e_parts)
            else:
                Xall = np.zeros((0, 18), dtype=np.int64)
                eall = np.zeros((0,), dtype=np.int64)
            return (Xall, np.array(ys, dtype=np.int64), eall, fams,
                    flow_keys, rows_all)

        (X_train, y_train, expert_train, families_train,
         _train_flow_keys, _train_rows) = assemble(train_sessions,
                                                    train_order)
        (X_gold, y_gold, expert_gold, families_gold,
         gold_flow_keys, gold_rows_all) = assemble(golden_sessions,
                                                   golden_order)

        train_dict = _concat_continual([
            rows_to_continual_dict(train_sessions[k]["rows"],
                                   train_sessions[k]["family"],
                                   train_sessions[k]["y"])
            for k in train_order])
        golden_dict = _concat_continual([
            rows_to_continual_dict(golden_sessions[k]["rows"],
                                   golden_sessions[k]["family"],
                                   golden_sessions[k]["y"])
            for k in golden_order])

        heldout_header = (list(ot.FEATURE_NAMES)
                          + ["expert_id", "label", "family", "src_ip",
                             "dst_ip", "src_port", "dst_port", "proto"])
        heldout_path = MODELS_DIR / "heldout_flows18.csv"
        with open(heldout_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(heldout_header)
            for label in golden_order:
                sess = golden_sessions[label]
                for r in sess["rows"]:
                    feat_vals = [r.get("feat_%d" % j, r.get(nm, "0"))
                                 for j, nm in enumerate(ot.FEATURE_NAMES)]
                    w.writerow(feat_vals
                               + [r.get("expert_id", "0"),
                                  int(sess["y"]), str(sess["family"]),
                                  r.get("src_ip", ""), r.get("dst_ip", ""),
                                  r.get("src_port", ""),
                                  r.get("dst_port", ""), r.get("proto", "")])

        # Downsample slow_headers via canonical slowloris mapping.
        canon_map = {"slow_headers": "slowloris"}
        rev_map = {v: k for k, v in canon_map.items()}
        families_mapped = [canon_map.get(f, f) for f in families_train]
        Xds, y_ds, fam_canon_ds, expert_ds, ds_stats = \
            ot.downsample_slowloris(X_train, y_train, families_mapped,
                                    expert_ids=expert_train, seed=42)
        fam_ds = [rev_map.get(f, f) for f in fam_canon_ds]
        if expert_ds is None:
            expert_ds = np.zeros((len(y_ds),), dtype=np.int64)
        per_family_after = {}
        for f in fam_ds:
            per_family_after[f] = per_family_after.get(f, 0) + 1
        ds_record = dict(ds_stats)
        ds_record.update({
            "train_rows_before": int(len(y_train)),
            "train_rows_after": int(len(y_ds)),
            "per_family_after": {k: int(v) for k, v in
                                 sorted(per_family_after.items())},
            "canonical_family_mapping": dict(sorted(canon_map.items())),
            "note": ("downsample_slowloris matches exact slowloris/"
                     "http_flood/tls_c2 labels; slow_headers capture "
                     "label was mapped to canonical slowloris for "
                     "this call and mapped back afterwards."),
        })
        receipt["dataset"]["downsample"] = ds_record

        # ---- Wave0 fit (OG-Bidir only) + calibration on golden+train ----
        og_bidir = ot.OrthoGuardTrainer(bidir=True)
        og_bidir.fit(Xds, y_ds, expert_ids=expert_ds, families=fam_ds)
        # Combined validation (golden + downsampled train, attacks
        # present) so Tier1 leaf purity / Tier2 sweeps see attack rows;
        # flow_keys are concatenated to match (downsampling keeps a
        # sorted subsequence of X_train, realigned by exact row match
        # when slowloris rows were dropped).
        if len(_train_flow_keys) == len(y_ds):
            train_flow_keys_ds = list(_train_flow_keys)
        else:
            train_flow_keys_ds = []
            _pos = 0
            for _j in range(len(y_ds)):
                _want = (tuple(int(v) for v in Xds[_j]), int(y_ds[_j]),
                         str(fam_canon_ds[_j]), int(expert_ds[_j]))
                _found = None
                while _pos < len(y_train):
                    _cand = (tuple(int(v) for v in X_train[_pos]),
                             int(y_train[_pos]),
                             str(families_mapped[_pos]),
                             int(expert_train[_pos]))
                    _pos += 1
                    if _cand == _want:
                        _found = _train_flow_keys[_pos - 1]
                        break
                train_flow_keys_ds.append(
                    _found if _found is not None
                    else ("__val_train_%d" % _j, 0, "", 0, 0))
        val_X = np.concatenate([X_gold, Xds], axis=0)
        val_y = np.concatenate([y_gold, y_ds], axis=0)
        val_families = list(families_gold) + list(fam_ds)
        val_expert = np.concatenate([expert_gold, expert_ds], axis=0)
        val_flow_keys = list(gold_flow_keys) + list(train_flow_keys_ds)
        calib_b = og_bidir.calibrate(val_X, val_y, val_families,
                                     val_expert, flow_keys=val_flow_keys,
                                     alpha_fpr=ALPHA_FPR)
        calib_wave0 = calibration_entry(og_bidir, calib_b)
        wave0_t1 = MODELS_DIR / "wave0_tier1.csv"
        wave0_t2 = MODELS_DIR / "wave0_tier2.csv"
        og_bidir.export_tier1_csv(str(wave0_t1))
        og_bidir.export_tier2_csv(str(wave0_t2))
        # Aliases expected by control_plane/test_phase5_continual.py
        # wave0_bidir parity (ortho_bidir_tier1/2.csv in models/phase5b).
        shutil.copyfile(str(wave0_t1),
                        str(MODELS_DIR / "ortho_bidir_tier1.csv"))
        shutil.copyfile(str(wave0_t2),
                        str(MODELS_DIR / "ortho_bidir_tier2.csv"))
        with open(MODELS_DIR / "calibration.json", "w",
                  encoding="utf-8", newline="\n") as fh:
            json.dump({"bidir": calib_wave0}, fh, indent=2, sort_keys=True)
            fh.write("\n")
        write_pool_csv(MODELS_DIR / "golden_pool.csv", golden_dict)
        write_pool_csv(MODELS_DIR / "replay_pool.csv", train_dict)
        receipt["calibration"] = {"bidir": calib_wave0}
        # Wave0 degenerate gate (fatal): the exported trainer must
        # reproduce replay attacks at >= the learner recall floor.
        _gate_learner = cl.ContinualLearner(golden_dict, train_dict)
        _gate_learner.active_trainer = og_bidir
        _gate = _gate_learner.verify_baseline()
        _offload = _as_dict(calib_b).get("tier1_offload_eval")
        if _offload is None:
            _offload = _as_dict(
                og_bidir.calibration_).get("tier1_offload_eval")
        receipt["wave0_gate"] = {
            "pass": bool(_gate.get("pass")),
            "replay_recall": _gate.get("replay_recall"),
            "golden_normal_fpr": _gate.get("golden_normal_fpr"),
            "golden_chaos_fpr": _gate.get("golden_chaos_fpr"),
            "min_replay_recall": _gate.get("min_replay_recall"),
            "feasible_tier1": bool(calib_wave0.get("feasible_tier1")),
            "feasible_tier2": bool(calib_wave0.get("feasible_tier2")),
            "tier1_offload_eval": _offload}
        if not receipt["wave0_gate"]["pass"]:
            raise RuntimeError(
                "Wave-0 degenerate: verify_baseline failed: %s"
                % (receipt["wave0_gate"],))
        receipt["calibration_subgroups"] = {
            "alpha_fpr": float(ALPHA_FPR),
            "note": ("calibrate() constrains only exact benign_normal "
                     "and benign_3g families; benign_flash/benign_chaos "
                     "below are post-calibration golden subgroup FPRs "
                     "(flow-grouped first evaluated snapshot)."),
            "bidir": heldout_subgroup_fprs(
                og_bidir, X_gold, y_gold, families_gold, expert_gold,
                gold_flow_keys,
                ["benign_normal", "benign_flash", "benign_chaos"]),
        }
        receipt["models"] = {
            "og_bidir_wave0": dict(
                og_bidir.stats_,
                train_accuracy_cascade=cascade_accuracy(
                    og_bidir, Xds, y_ds, expert_ds),
                calibration=_as_dict(og_bidir.calibration_)
                or _as_dict(calib_b),
                tier1_csv=str(wave0_t1), tier2_csv=str(wave0_t2),
                alias_tier1_csv=str(MODELS_DIR / "ortho_bidir_tier1.csv"),
                alias_tier2_csv=str(MODELS_DIR / "ortho_bidir_tier2.csv"),
                heldout_flows18=str(heldout_path),
                golden_pool_csv=str(MODELS_DIR / "golden_pool.csv"),
                replay_pool_csv=str(MODELS_DIR / "replay_pool.csv"),
                golden_counts=continual_counts(golden_dict),
                replay_counts=continual_counts(train_dict)),
        }

        # ---- Wave0 eval (recorded; benches seeded) ----
        wave0_eval = {"errors": []}
        receipt["wave0"]["eval"] = wave0_eval
        try:
            wave0_eval["attach"] = attach_model(
                "wave0", wave0_t1, wave0_t2, calib_wave0, enforce=1,
                ringbuf=0, capture_horizons=0)
            clean = og_eval_window(
                "wave0_clean", "wave0_eval",
                specs=[("multi", "attack_engine/live_multi_benign.py",
                        multi_args(15, concurrency=8))], duration=15)
            clean["multi"] = multi_summary(clean["agents"].get("multi"))
            clean["fpr_latched"] = clean.get("detection_latched")
            clean["completion_rate"] = clean["multi"].get("completion_rate")
            clean["p95_ms"] = clean["multi"].get("p95_ms")
            wave0_eval["clean"] = clean
            chaos_rec = {"profile": "gilbert_burst"}
            try:
                chaos_rec["apply"] = _require_chaos_ok(
                    run_chaos(["apply", "gilbert_burst"]),
                    "wave0 eval apply gilbert_burst")
                og_set_config(lan_drop_pct=25)
                chaos_rec["lan_drop_pct_set"] = 25
                ch = og_eval_window(
                    "wave0_chaos_gilbert", "wave0_eval",
                    specs=[("multi", "attack_engine/live_multi_benign.py",
                            multi_args(15, concurrency=8))], duration=15)
                ch["multi"] = multi_summary(ch["agents"].get("multi"))
                ch["fpr_latched"] = ch.get("detection_latched")
                ch["completion_rate"] = ch["multi"].get("completion_rate")
                ch["p95_ms"] = ch["multi"].get("p95_ms")
                ch["chaos"] = chaos_rec
                wave0_eval["chaos_gilbert"] = ch
            except Exception as exc:
                chaos_rec["error"] = "%s: %s" % (type(exc).__name__, exc)
                wave0_eval["chaos_gilbert"] = {"chaos": chaos_rec,
                                               "error": chaos_rec["error"]}
                wave0_eval["errors"].append(str(exc))
            finally:
                try:
                    chaos_rec["clear"] = _require_chaos_ok(
                    run_chaos(["clear"]), "clear wave0_eval chaos")
                except Exception as exc:
                    chaos_rec["clear_error"] = "%s: %s" % (
                        type(exc).__name__, exc)
                try:
                    og_set_config(lan_drop_pct=0)
                    chaos_rec["lan_drop_pct_restored"] = 0
                except Exception as exc:
                    chaos_rec["lan_restore_error"] = "%s: %s" % (
                        type(exc).__name__, exc)
            # Seeded benches on golden rows (in-memory tier1 classes).
            min_pkts_b = _as_int(calib_wave0.get("min_pkts_to_eval", 5), 5)

            def find_seed(want_label, want_t1):
                # fast seed scans golden (benign); slow seed scans the
                # downsampled TRAIN rows (golden is benign-only).
                if int(want_label) == 1:
                    Xsrc, ysrc = X_train, y_train
                else:
                    Xsrc, ysrc = X_gold, y_gold
                for i in range(len(ysrc)):
                    if int(ysrc[i]) != int(want_label):
                        continue
                    if int(Xsrc[i, 0]) < min_pkts_b:
                        continue
                    if int(ot.eval_tier1_nodes(og_bidir.tier1_nodes,
                                                Xsrc[i])) != int(want_t1):
                        continue
                    return int(i)
                return None

            def seed_meta(idx, source="golden"):
                if idx is None:
                    return {"seed_row_found": False, "seed_row_index": None,
                            "seed_source": source}
                if source == "train":
                    Xs, ys, es = X_train, y_train, expert_train
                else:
                    Xs, ys, es = X_gold, y_gold, expert_gold
                return {"seed_row_found": True, "seed_row_index": int(idx),
                        "seed_source": source,
                        "seed_pkt_count": int(Xs[idx, 0]),
                        "seed_srv_pkts": int(Xs[idx, 15]),
                        "seed_srv_bytes": int(Xs[idx, 16]),
                        "seed_mean_pkt_len": int(Xs[idx, 2]),
                        "seed_expert_id": int(es[idx]),
                        "seed_label": int(ys[idx])}

            def write_seed_csv(idx, kind, source="golden"):
                pth = WORK / ("bench_seed_%s.csv" % kind)
                if source == "train":
                    Xs, ys, es, fs, rows_src = (X_train, y_train,
                                                expert_train,
                                                families_train, _train_rows)
                else:
                    Xs, ys, es, fs, rows_src = (X_gold, y_gold, expert_gold,
                                                families_gold, gold_rows_all)
                r = rows_src[idx]
                with open(pth, "w", newline="", encoding="utf-8") as fh:
                    w = csv.writer(fh, lineterminator="\n")
                    w.writerow(heldout_header)
                    w.writerow([int(v) for v in Xs[idx]]
                               + [int(es[idx]), int(ys[idx]),
                                  str(fs[idx]),
                                  r.get("src_ip", ""), r.get("dst_ip", ""),
                                  r.get("src_port", ""),
                                  r.get("dst_port", ""), r.get("proto", "")])
                return pth

            def og_bench_seeded(mode, kind, idx, source="golden"):
                meta = seed_meta(idx, source)
                cmd = [str(LOADER), "og-bench", str(TIER1_OBJ),
                       str(TIER2_OBJ),
                       "--tier1-model", str(wave0_t1),
                       "--tier2-model", str(wave0_t2),
                       "--mode", mode, "--repeats", str(BENCH_REPEATS)]
                if idx is None:
                    input_flows = str(heldout_path)
                    cmd += ["--input-flows", input_flows]
                else:
                    input_flows = str(write_seed_csv(idx, kind, source))
                    cmd += ["--input-flows", input_flows,
                            "--seed-pkt-count", str(meta["seed_pkt_count"]),
                            "--seed-srv-pkts", str(meta["seed_srv_pkts"]),
                            "--seed-srv-bytes", str(meta["seed_srv_bytes"]),
                            "--seed-pkt-len", str(meta["seed_mean_pkt_len"])]
                result = bench_trials(cmd)
                result.update(meta)
                result["bench_mode"] = mode
                result["input_flows"] = input_flows
                return result

            fast_idx = find_seed(0, 0)
            slow_idx = find_seed(1, 2)
            bench_fast = og_bench_seeded("fast_pass", "fast", fast_idx,
                                         "golden")
            bench_slow = og_bench_seeded("slow_tier2", "slow", slow_idx,
                                         "train")
            wave0_eval["bench"] = {
                "og_fast": bench_fast, "og_slow": bench_slow,
                "seed_selection": {"fast": seed_meta(fast_idx, "golden"),
                                   "slow": seed_meta(slow_idx, "train")},
                "bench_rcs": ([int(r) for r in bench_fast.get("rcs", [])]
                              + [int(r) for r in bench_slow.get("rcs", [])]),
                "bench_rc_note": ("bench rc!=0 recorded, not fatal "
                                  "(eval-class failure policy)"),
            }
        except Exception as exc:
            wave0_eval["errors"].append("%s: %s" % (type(exc).__name__, exc))
        finally:
            try:
                _drec = detach_current(fatal=False)
                if _drec.get("stack") is not None:
                    wave0_eval["detach_after"] = _drec
            except Exception as exc:
                wave0_eval["errors"].append("detach: %s: %s"
                                            % (type(exc).__name__, exc))


        # ---- Exp5A Wave1: attach wave0 (enforce=1, bank 0) ----
        exp5a = {"errors": []}
        receipt["exp5a"] = exp5a
        calib_wave1 = dict(calib_wave0)
        calib_wave1["min_pkts_to_eval"] = 4
        exp5a["attach_wave1"] = attach_model(
            "wave0", wave0_t1, wave0_t2, calib_wave1, enforce=1,
            ringbuf=0, capture_horizons=0)
        wave1_ringbuf_config = {"min_pkts": 4, "ringbuf": 1,
                                "cooldown_ms": 1000, "rate": 1000,
                                "burst": 200}
        og_set_config(**wave1_ringbuf_config)
        receipt["wave1_ringbuf_config"] = dict(wave1_ringbuf_config)
        exp5a["wave1_ringbuf_config"] = dict(wave1_ringbuf_config)
        exp5a["ringbuf_enabled_after_attach"] = dict(
            wave1_ringbuf_config, note=(
                "Phase 5B ringbuf density config applied via "
                "og-set-config after attach (min_pkts=4, "
                "cooldown_ms=1000, rate=1000, burst=200; kwargs per "
                "SET_CONFIG_FLAGS); suspect ringbuf emits on tier2 "
                "escalations"))

        # Step 0: undefended impact (enforce=0 + concurrent probe).
        og_set_config(enforce=0)
        undef = {}
        undef_specs = [
            ("undefended_rudy_B",
             ["slowhttptest", "-B", "-c", "150", "-i", "2", "-l", "20",
              "-s", "8192", "-u", "http://10.10.2.2:8080/upload"]),
            ("undefended_slowread_X",
             ["slowhttptest", "-X", "-c", "150", "-i", "2", "-l", "20",
              "-u", "http://10.10.2.2:8080/assets/large.bin"]),
        ]
        for uname_, ucmd in undef_specs:
            try:
                usess = og_eval_window(
                    uname_, "wave1_undefended", specs=[probe_spec(20)],
                    duration=20,
                    externals=[("slowhttptest", uname_, ucmd, 180)])
                psucc = probe_success_from(usess["agents"].get("probe"))
                usess["probe_success"] = psucc
                usess["asr"] = 1.0 - psucc
                undef[uname_] = usess
            except Exception as exc:
                undef[uname_] = {"error": "%s: %s"
                                 % (type(exc).__name__, exc)}
        exp5a["undefended"] = undef

        # Step 1: enforcing zero-day attacks + telemetry + events.
        og_set_config(enforce=1, ringbuf=1)
        wave1_full = {}
        wave1_recs = {}
        wave1_attacks = [
            ("rudy_B", "external",
             ["slowhttptest", "-B", "-c", "150", "-i", "2", "-l", "20",
              "-s", "8192", "-u", "http://10.10.2.2:8080/upload"],
             20, True, None),
            ("slowread_X", "external",
             ["slowhttptest", "-X", "-c", "150", "-i", "2", "-l", "20",
              "-u", "http://10.10.2.2:8080/assets/large.bin"],
             20, True, None),
            ("feedback_tls", "feedback", None, 15, False, "B2"),
        ]
        for atk, akind, acmd, adur, aprobe, abudget in wave1_attacks:
            arec = wave1_attack_session(atk, akind, acmd, adur, aprobe,
                                        budget=abudget)
            wave1_full[atk] = {"events": arec.pop("_events", []),
                               "telemetry": arec.pop("_telemetry_obj", {})}
            wave1_recs[atk] = arec
        exp5a["wave1_enforcing"] = wave1_recs

        # Labelling: per-attack OutcomeOracle (that attack telemetry).
        t_label_start = time.monotonic()
        pool_parts, per_attack_oracle = [], {}
        tot_attack = tot_benign = tot_abstain = tot_events = tot_flips = 0
        for atk, akind, acmd, adur, aprobe, abudget in wave1_attacks:
            events = wave1_full[atk]["events"]
            tel_obj = wave1_full[atk]["telemetry"]
            c2d = wave1_recs[atk].get("c2_valid_delta")
            _win_c2 = _as_int(_as_dict(wave1_recs[atk].get(
                "sampler_summary")).get("window_c2_delta"), 0)
            if _win_c2 <= 0:
                _win_c2 = _as_int(_as_dict(_as_dict(
                    tel_obj).get("window")).get("window_c2_delta"), 0)
            if _win_c2 > 0:
                c2d = _win_c2
            oracle = vt.OutcomeOracle.label_events(
                events, tel_obj, confidence_gating=True,
                c2_delta=c2d, seed=42)
            counts = _as_dict(oracle.get("counts"))
            labels = list(oracle.get("labels") or [])
            part = labeled_events_to_continual(events, labels, atk)
            pool_parts.append(part)
            tot_attack += _as_int(counts.get("attack"))
            tot_benign += _as_int(counts.get("benign"))
            tot_abstain += _as_int(counts.get("abstain"))
            tot_events += int(len(events))
            tot_flips += _as_int(oracle.get("noise_flips"))
            per_attack_oracle[atk] = {
                "counts": counts, "noise_eta": oracle.get("noise_eta"),
                "noise_flips": oracle.get("noise_flips"),
                "events": int(len(events)),
                "accepted": int(part.get("_accepted", 0)),
                "telemetry_summary": wave1_recs[atk].get(
                    "telemetry_summary"),
                "sampler_summary": wave1_recs[atk].get(
                    "sampler_summary"),
                "c2_delta_used": c2d}
        wave1_pool = _concat_continual(pool_parts)
        wave1_pool_csv = WORK / "wave1_pool.csv"
        write_pool_csv(wave1_pool_csv, wave1_pool)
        exp5a["oracle"] = {
            "mode": "per-attack OutcomeOracle.label_events(events, "
                    "attack telemetry incl. concurrent sampler "
                    "window, confidence_gating=True, "
                    "c2_delta=sampler window_c2_delta when >0 else "
                    "attack c2_valid_delta, seed=42)",
            "counts": {"attack": int(tot_attack),
                       "benign": int(tot_benign),
                       "abstain": int(tot_abstain)},
            "noise_flips": int(tot_flips),
            "total_events": int(tot_events),
            "abstain_fraction": _rate(tot_abstain, tot_events),
            "per_attack": per_attack_oracle,
            "pool_csv": str(wave1_pool_csv),
            "pool_counts": continual_counts(wave1_pool),
            "family_rules": ("label1: dst_port 9443 -> tls_c2_zd else "
                             "slow_zd; label0 -> benign_normal")}

        # Retrain (guarded) + hot-swap on ACCEPT (recorded on failure).
        retrain_rec = run_continual_cli(
            str(wave1_pool_csv), str(MODELS_DIR / "golden_pool.csv"),
            str(MODELS_DIR / "replay_pool.csv"), "guarded",
            str(WORK / "wave1_out"), init_tier1=str(wave0_t1),
            init_tier2=str(wave0_t2),
            init_calibration=str(MODELS_DIR / "calibration.json"),
            timeout=600)
        report = _as_dict(retrain_rec.get("report"))
        decision = report.get("decision") or "ERROR"
        if retrain_rec.get("rc") != 0 or retrain_rec.get("timeout"):
            decision = "ERROR"
        telemetry_ms_total = 0.0
        for _atk in wave1_recs:
            telemetry_ms_total += _as_float(_as_dict(
                wave1_recs[_atk].get("telemetry_collect")).get(
                    "duration_ms"))
        swap_rec = None
        promoted_calib = {}
        if decision == "ACCEPT":
            wave1_out = WORK / "wave1_out"
            promoted_calib = _load_calib_bidir(
                wave1_out / "calibration.json")
            shadow = 1 - int(state["active_bank"])
            swap_rec = hot_swap(
                shadow, str(wave1_out / "tier1.csv"),
                str(wave1_out / "tier2.csv"),
                _as_int(promoted_calib.get("tier2_vote_threshold", 0), 0),
                _as_int(promoted_calib.get("sticky_weight_x10", 20), 20),
                salt=12345, pace_us=50)
            swap_rec["shadow_bank_requested"] = int(shadow)
            swap_rec["model_kind"] = "promoted"
            parsed_swap = _as_dict(swap_rec.get("parsed"))
            if swap_rec.get("rc") == 0 and parsed_swap.get("new_bank") is not None:
                new_bank = int(parsed_swap["new_bank"])
                state["active_bank"] = new_bank
                state["model_kind"] = "promoted"
                final_kind = "promoted"
                state["bank_transitions"].append(
                    {"event": "hot_swap", "model_kind": "promoted",
                     "active_bank": new_bank, "salt": 12345,
                     "shadow_write_ms": swap_rec.get("shadow_write_ms"),
                     "atomic_flip_us": swap_rec.get("atomic_flip_us")})
                shutil.copyfile(str(wave1_out / "tier1.csv"),
                                str(MODELS_DIR / "promoted_tier1.csv"))
                shutil.copyfile(str(wave1_out / "tier2.csv"),
                                str(MODELS_DIR / "promoted_tier2.csv"))
                shutil.copyfile(str(wave1_out / "calibration.json"),
                                str(MODELS_DIR / "promoted_calibration.json"))
                exp5a["promoted_exports"] = {
                    "tier1_csv": str(MODELS_DIR / "promoted_tier1.csv"),
                    "tier2_csv": str(MODELS_DIR / "promoted_tier2.csv"),
                    "calibration_json": str(
                        MODELS_DIR / "promoted_calibration.json"),
                    "note": ("copied from the Wave1 CLI out-dir after a "
                             "successful hot-swap (test_phase5 parity "
                             "wave1_promoted inputs)")}
            else:
                exp5a["hot_swap_error"] = (
                    "hot-swap failed rc=%s; Wave2 continues on the "
                    "previous bank (model_kind=%s)"
                    % (swap_rec.get("rc"), state["model_kind"]))
                exp5a["errors"].append(exp5a["hot_swap_error"])
        t_adapt_end = time.monotonic()
        shadow_ms = _as_float(_as_dict(swap_rec).get("shadow_write_ms"))
        flip_us = _as_float(_as_dict(swap_rec).get("atomic_flip_us"))
        retrain_ms_r = _as_float(report.get("retrain_ms"))
        canary_ms_r = _as_float(report.get("canary_ms"))
        exp5a["retrain"] = {
            "rc": retrain_rec.get("rc"), "timeout": retrain_rec.get("timeout"),
            "module_form": retrain_rec.get("module_form"),
            "cmd": retrain_rec.get("cmd"), "wall_s": retrain_rec.get("wall_s"),
            "decision": decision, "report": report,
            "stdout_tail": retrain_rec.get("stdout_tail"),
            "stderr_tail": retrain_rec.get("stderr_tail")}
        exp5a["swap"] = swap_rec
        exp5a["adaptation"] = {
            "decision": decision,
            "final_model_kind": final_kind,
            "active_bank": int(state["active_bank"]),
            "telemetry_ms_total": float(telemetry_ms_total),
            "retrain_ms": retrain_ms_r,
            "canary_ms": canary_ms_r,
            "shadow_write_ms": shadow_ms if swap_rec else None,
            "atomic_flip_us": flip_us if swap_rec else None,
            "adapt_components_sum_s": float(
                (telemetry_ms_total + retrain_ms_r + canary_ms_r
                 + shadow_ms + flip_us / 1000.0) / 1000.0),
            "total_adapt_s": float(t_adapt_end - t_label_start),
            "total_adapt_definition": (
                "total_adapt_s = measured wall from labelling start "
                "(enforcing attacks finished) to retrain/hot-swap end; "
                "adapt_components_sum_s = telemetry_ms_total + "
                "retrain_ms + canary_ms + shadow_write_ms + "
                "atomic_flip_us/1000 (telemetry itself was collected "
                "per attack via the concurrent sampler window "
                "stopped after each attack plus the post-attack "
                "collect, before labelling)"),
            "wave2_model_label": final_kind}

        # ---- Wave2 on the live (possibly hot-swapped) BPF ----
        def w2_eval(name, specs=None, duration=15, externals=None,
                    track_c2=False):
            try:
                return og_eval_window(name, "wave2", specs=specs,
                                      duration=duration,
                                      externals=externals,
                                      track_c2=track_c2)
            except Exception as exc:
                return {"label": name,
                        "error": "%s: %s" % (type(exc).__name__, exc),
                        "agents": {}, "externals": {}, "stats_delta": {},
                        "detection_latched": None, "offload": None}

        def w2_probe_asr(sess):
            _probe = sess["agents"].get("probe") \
                if isinstance(sess.get("agents"), dict) else None
            psucc = probe_success_from(_probe) if _probe is not None else None
            sess["probe_success"] = psucc
            sess["asr"] = (1.0 - psucc) if psucc is not None else None
            return sess

        wave2 = {}
        wave2["exact_rudy"] = w2_probe_asr(w2_eval(
            "exact_rudy", specs=[probe_spec(20)], duration=20,
            externals=[("slowhttptest", "exact_rudy",
                        ["slowhttptest", "-B", "-c", "150", "-i", "2",
                         "-l", "20", "-s", "8192",
                         "-u", "http://10.10.2.2:8080/upload"], 180)]))
        wave2["exact_slowread"] = w2_probe_asr(w2_eval(
            "exact_slowread", specs=[probe_spec(20)], duration=20,
            externals=[("slowhttptest", "exact_slowread",
                        ["slowhttptest", "-X", "-c", "150", "-i", "2",
                         "-l", "20",
                         "-u", "http://10.10.2.2:8080/assets/large.bin"],
                        180)]))
        for fb_name, fb_budget in (("exact_feedback", "B2"),
                                   ("near_variant_feedback", "B3")):
            fb_sess = w2_eval(
                fb_name,
                specs=[("feedback",
                        "attack_engine/live_feedback_attacker.py",
                        feedback_args(fb_budget, duration=15,
                                      probe_duration=2, candidates=5))],
                duration=15, track_c2=True)
            fb_sum = feedback_summary(fb_sess["agents"].get("feedback")) \
                if isinstance(fb_sess.get("agents"), dict) else {}
            fb_sess["feedback"] = fb_sum
            fb_sess["budget"] = fb_budget
            fb_sess["asr"] = fb_sum.get("asr_live")
            wave2[fb_name] = fb_sess
        wave2["historical_slowheaders"] = w2_probe_asr(w2_eval(
            "historical_slowheaders", specs=[probe_spec(15)], duration=15,
            externals=[("slowhttptest", "historical_slowheaders",
                        ["slowhttptest", "-H", "-c", "150", "-i", "2",
                         "-l", "15", "-u", "http://10.10.2.2:8080/"], 90)]))
        clean2 = w2_eval(
            "wave2_clean",
            specs=[("multi", "attack_engine/live_multi_benign.py",
                    multi_args(15, concurrency=8))], duration=15)
        clean2["multi"] = multi_summary(clean2["agents"].get("multi")) \
            if isinstance(clean2.get("agents"), dict) else {}
        clean2["fpr_latched"] = clean2.get("detection_latched")
        clean2["completion_rate"] = clean2["multi"].get("completion_rate")
        clean2["p95_ms"] = clean2["multi"].get("p95_ms")
        wave2["clean"] = clean2
        w2_chaos = {"profile": "gilbert_burst"}
        try:
            w2_chaos["apply"] = _require_chaos_ok(
                run_chaos(["apply", "gilbert_burst"]),
                "wave2 apply gilbert_burst")
            og_set_config(lan_drop_pct=25)
            w2_chaos["lan_drop_pct_set"] = 25
            ch2 = w2_eval(
                "wave2_chaos_gilbert",
                specs=[("multi", "attack_engine/live_multi_benign.py",
                        multi_args(15, concurrency=8))], duration=15)
        except Exception as exc:
            w2_chaos["error"] = "%s: %s" % (type(exc).__name__, exc)
            ch2 = {"error": w2_chaos["error"], "agents": {},
                   "stats_delta": {}, "detection_latched": None}
        finally:
            try:
                w2_chaos["clear"] = _require_chaos_ok(
                    run_chaos(["clear"]), "clear wave2 chaos")
            except Exception as exc:
                w2_chaos["clear_error"] = "%s: %s" % (
                    type(exc).__name__, exc)
            try:
                og_set_config(lan_drop_pct=0)
                w2_chaos["lan_drop_pct_restored"] = 0
            except Exception as exc:
                w2_chaos["lan_restore_error"] = "%s: %s" % (
                    type(exc).__name__, exc)
        if isinstance(ch2.get("agents"), dict):
            ch2["multi"] = multi_summary(ch2["agents"].get("multi"))
            ch2["completion_rate"] = ch2["multi"].get("completion_rate")
            ch2["p95_ms"] = ch2["multi"].get("p95_ms")
        ch2["fpr_latched"] = ch2.get("detection_latched")
        ch2["chaos"] = w2_chaos
        wave2["chaos_gilbert"] = ch2
        exp5a["wave2"] = wave2
        exp5a["wave2_model_kind"] = final_kind
        exp5a["wave2_decision"] = decision
        exp5a["near_variant_note"] = (
            "near_variant_feedback uses feedback budget B3 (different "
            "tcp_maxseg/pad_bytes ranges) vs Wave1 B2; "
            "live_feedback_attacker.py exposes no variant CLI flag, "
            "so the budget change is the near-variant perturbation.")
        vs_rows = []
        for w1name, w2name in (("rudy_B", "exact_rudy"),
                               ("slowread_X", "exact_slowread"),
                               ("feedback_tls", "exact_feedback")):
            w1r = _as_dict(wave1_recs.get(w1name))
            w2r = _as_dict(wave2.get(w2name))
            vs_rows.append({
                "attack": w1name, "wave2_session": w2name,
                "wave1_asr": w1r.get("asr"),
                "wave2_asr": w2r.get("asr"),
                "wave1_detection_latched": w1r.get("detection_latched"),
                "wave2_detection_latched": w2r.get("detection_latched"),
                "wave1_probe_success": w1r.get("probe_success"),
                "wave2_probe_success": w2r.get("probe_success"),
                "wave1_events_captured": w1r.get("events_captured"),
                "wave1_ringbuf_emitted_delta": w1r.get(
                    "ringbuf_emitted_delta"),
                "wave2_offload": w2r.get("offload"),
                "wave2_budget": w2r.get("budget")})
        exp5a["wave1_vs_wave2"] = vs_rows


        # ---- Exp5B: natural noise + sweeps (CLI-only except 5B-0) ----
        exp5b = {"errors": []}
        receipt["exp5b"] = exp5b
        if final_kind == "promoted":
            init_t1 = MODELS_DIR / "promoted_tier1.csv"
            init_t2 = MODELS_DIR / "promoted_tier2.csv"
            init_cal = MODELS_DIR / "promoted_calibration.json"
            final_calib_dict = _load_calib_bidir(init_cal)
        else:
            init_t1 = wave0_t1
            init_t2 = wave0_t2
            init_cal = MODELS_DIR / "calibration.json"
            final_calib_dict = calib_wave0
        golden_pool_csv = MODELS_DIR / "golden_pool.csv"
        replay_pool_csv = MODELS_DIR / "replay_pool.csv"
        exp5b["config"] = {
            "sweep_init_model_kind": final_kind,
            "sweep_init_tier1": str(init_t1), "sweep_init_tier2": str(init_t2),
            "sweep_init_calibration": str(init_cal),
            "golden_csv": str(golden_pool_csv),
            "replay_csv_initial": str(replay_pool_csv),
            "pool_cap": int(SWEEP_POOL_CAP),
            "replay_cap": int(SWEEP_REPLAY_CAP),
            "waves_per_sequence": int(SWEEP_WAVES),
            "cli_timeout_s": 180,
            "taskset": list(TASKSET),
            "note": ("Wave1 pool capped to 3000 seeded rows (seed 1001) "
                     "per sweep wave; golden used in full; replay "
                     "initially capped to 6000 seeded rows (seed 2002) "
                     "and re-capped to 6000 after each ACCEPT advance "
                     "(seeded subsample); CLI timeouts recorded as "
                     "wave ERROR and the sequence continues.")}
        golden_dict_sweep = cl.read_rows_csv(str(golden_pool_csv))
        replay_dict_sweep = cl.read_rows_csv(str(replay_pool_csv))
        base_pool = _copy_continual(wave1_pool)
        base_capped = _cap_continual(base_pool, SWEEP_POOL_CAP, seed=1001)
        exp5b["config"]["base_pool_counts"] = continual_counts(base_pool)
        exp5b["config"]["base_capped_counts"] = continual_counts(base_capped)

        # 5B-0 natural oracle noise under chaos (enforce=0 ringbuf).
        try:
            exp5b["natural_noise_detach_before"] = detach_current(
                fatal=True)
            a0 = og_attach(enforce=0, bidir=1, admission=1,
                           min_pkts=_as_int(
                               calib_wave0.get("min_pkts_to_eval", 5), 5),
                           ringbuf=1, force_t2=0)
            exp5b["natural_noise_attach_rc"] = int(a0.returncode)
            exp5b["natural_noise_attach_stderr_tail"] = _tail(a0.stderr)
            if a0.returncode != 0:
                raise RuntimeError("5B-0 og-attach failed rc=%d: %s"
                                   % (a0.returncode,
                                      (a0.stderr or "")[-2000:]))
            state["attached"] = "og"
            state["active_bank"] = 0
            state["model_kind"] = "exp5b0_capture"
            og_set_config(enforce=0, bidir=1, admission=1, force_t2=0,
                          ringbuf=1, capture_horizons=0, bank=0)
            natural = {}
            for profile in ("gilbert_burst", "severe_chaos"):
                nentry = {"profile": profile, "errors": []}
                consumer0 = None
                sampler0 = None
                try:
                    nentry["chaos_apply"] = _require_chaos_ok(
                        run_chaos(["apply", profile]),
                        "5B-0 apply %s" % profile)
                    try:
                        og_clear_state()
                    except Exception as exc:
                        nentry["errors"].append(
                            "og-clear-state: %s: %s"
                            % (type(exc).__name__, exc))
                    consumer0 = start_ringbuf_events(
                        "exp5b0_%s" % profile, 30)
                    try:
                        sampler0 = _start_sampler(
                            "exp5b0_%s" % profile)
                    except Exception as exc:
                        nentry["errors"].append(
                            "sampler start: %s: %s"
                            % (type(exc).__name__, exc))
                        sampler0 = None
                    sess0 = session_agents(
                        [("multi", "attack_engine/live_multi_benign.py",
                          multi_args(20, concurrency=8))], 20)
                    nentry["agents"] = sess0.get("agents", {})
                    nentry["agent_rc"] = sess0.get("agent_rc", {})
                    sampler_summary0 = {}
                    if sampler0 is not None:
                        sampler_summary0 = _stop_sampler(
                            sampler0, "exp5b0_%s" % profile)
                        sampler0 = None
                        nentry["sampler_summary"] = _sampler_subset(
                            sampler_summary0)
                    tel0 = collect_telemetry("exp5b0_%s" % profile)
                    nentry["telemetry_collect_ms"] = tel0["duration_ms"]
                    nentry["telemetry_summary"] = telemetry_summary(
                        tel0["telemetry"])
                    telemetry_for_oracle0 = dict(
                        _as_dict(tel0["telemetry"]))
                    telemetry_for_oracle0["window"] = _as_dict(
                        sampler_summary0)
                    fin0 = finish_ringbuf_events(consumer0)
                    consumer0 = None
                    events0 = fin0["events"]
                    nentry["events_captured"] = fin0["events_captured"]
                    nentry["consumer_rc"] = fin0["rc"]
                    if fin0.get("error"):
                        nentry["errors"].append(fin0["error"])
                    gated = vt.OutcomeOracle.label_events(
                        events0, telemetry_for_oracle0,
                        confidence_gating=True, seed=42)
                    ungated = vt.OutcomeOracle.label_events(
                        events0, telemetry_for_oracle0,
                        confidence_gating=False, seed=42)
                    g_counts = _as_dict(gated.get("counts"))
                    u_counts = _as_dict(ungated.get("counts"))
                    g_accepted = (_as_int(g_counts.get("attack"))
                                  + _as_int(g_counts.get("benign")))
                    u_total = (_as_int(u_counts.get("attack"))
                               + _as_int(u_counts.get("benign")))
                    nentry["events"] = int(len(events0))
                    nentry["accepted_gated"] = int(g_accepted)
                    nentry["abstain_gated"] = _as_int(g_counts.get("abstain"))
                    nentry["gated_counts"] = g_counts
                    nentry["ungated_counts"] = u_counts
                    nentry["false_attack_rate_gated"] = _rate(
                        _as_int(g_counts.get("attack")), g_accepted)
                    nentry["false_attack_rate_ungated"] = _rate(
                        _as_int(u_counts.get("attack")), u_total)
                    nentry["definition"] = (
                        "all flows truly benign: false-attack rate = "
                        "fraction of accepted labels equal to 1")
                except Exception as exc:
                    nentry["errors"].append("%s: %s"
                                            % (type(exc).__name__, exc))
                    if sampler0 is not None:
                        try:
                            nentry["sampler_summary"] = _sampler_subset(
                                _stop_sampler(
                                    sampler0, "exp5b0_%s" % profile))
                        except Exception:
                            pass
                        sampler0 = None
                    if consumer0 is not None:
                        try:
                            finish_ringbuf_events(consumer0)
                        except Exception:
                            pass
                finally:
                    try:
                        nentry["chaos_clear"] = run_chaos(["clear"])
                    except Exception as exc:
                        nentry["chaos_clear_error"] = "%s: %s" % (
                            type(exc).__name__, exc)
                natural[profile] = nentry
            exp5b["natural_noise"] = natural
        except Exception as exc:
            exp5b["natural_noise_error"] = "%s: %s" % (
                type(exc).__name__, exc)
            exp5b["errors"].append(exp5b["natural_noise_error"])
        finally:
            try:
                exp5b["natural_noise_detach"] = detach_current(fatal=False)
            except Exception as exc:
                exp5b["errors"].append("5B-0 detach: %s: %s"
                                       % (type(exc).__name__, exc))

        def safe_sequence(prefix, mode, builder):
            try:
                seq = run_wave_sequence(
                    prefix, mode, builder, str(golden_pool_csv),
                    replay_dict_sweep, str(init_t1), str(init_t2),
                    str(init_cal), timeout=180)
                seq.pop("replay_final", None)
                return seq
            except Exception as exc:
                return {"error": "%s: %s" % (type(exc).__name__, exc),
                        "mode": mode, "prefix": prefix, "waves": [],
                        "decisions": [], "rollbacks": 0,
                        "errors": int(SWEEP_WAVES), "accepts": 0,
                        "final_tier1": str(init_t1),
                        "final_tier2": str(init_t2),
                        "final_calibration": str(init_cal)}

        def zeroday_recall(seq):
            try:
                if not _as_dict(seq).get("final_tier1"):
                    return {"error": "no final model paths"}
                return eval_model_csvs(
                    seq["final_tier1"], seq["final_tier2"],
                    _load_calib_bidir(seq["final_calibration"]),
                    base_pool, want_label=1)
            except Exception as exc:
                return {"error": "%s: %s" % (type(exc).__name__, exc)}

        # 5B-1 eta sweep (controlled flips, seeded per wave).
        eta_table = {}
        for eta_idx, eta in enumerate(ETA_VALUES):
            eta_key = _num(eta)
            eta_table[eta_key] = {}
            for mode in ("guarded", "unguarded"):
                def eta_builder(wave, eta=eta, ei=eta_idx):
                    flipped, _n = _flip_labels(
                        base_capped, eta, 1000 + wave * 10 + ei)
                    return flipped
                seq1 = safe_sequence(
                    "exp5b1_%s_eta%s" % (mode, eta_key), mode, eta_builder)
                entry1 = _seq_wave10_metrics(seq1)
                entry1["eta"] = float(eta)
                entry1["mode"] = mode
                entry1["zeroday_recall_wave1_pool_attacks"] = \
                    zeroday_recall(seq1)
                entry1["sequence"] = seq1
                eta_table[eta_key][mode] = entry1
        guarded_qual = []
        unguarded_breaking_eta = None
        for eta in ETA_VALUES:
            g1 = _as_dict(_as_dict(eta_table.get(_num(eta))).get("guarded"))
            decs = list(g1.get("decisions") or [])
            fpr1 = g1.get("wave10_golden_normal_fpr")
            if (len(decs) == SWEEP_WAVES
                    and all(d == "ACCEPT" for d in decs)
                    and fpr1 is not None and float(fpr1) <= 0.05):
                guarded_qual.append(float(eta))
            if unguarded_breaking_eta is None:
                u1 = _as_dict(_as_dict(eta_table.get(_num(eta))).get(
                    "unguarded"))
                ufpr = u1.get("wave10_golden_normal_fpr")
                if ufpr is not None and float(ufpr) > 0.05:
                    unguarded_breaking_eta = float(eta)
        exp5b["eta_sweep"] = {
            "config": {"etas": [float(e) for e in ETA_VALUES],
                       "modes": ["guarded", "unguarded"],
                       "waves_per_sequence": int(SWEEP_WAVES),
                       "flip_method": ("orchestrator flips labels in a "
                                       "pool copy with numpy rng seeded "
                                       "1000+wave*10+eta_idx at rate eta "
                                       "(controlled-flip equivalent of "
                                       "oracle noise_eta)")},
            "table": eta_table,
            "breaking_point_guarded_eta": (
                max(guarded_qual) if guarded_qual else None),
            "breaking_point_guarded_definition": (
                "highest eta where guarded ACCEPTs all 10 waves AND "
                "wave10 golden_normal_fpr <= 0.05"),
            "breaking_point_unguarded_eta": unguarded_breaking_eta,
            "breaking_point_unguarded_definition": (
                "first eta where unguarded wave10 golden_normal_fpr "
                "> 0.05")}

        # 5B-2 poisoning sweep (benign-mimicry golden rows relabelled).
        golden_benign_idx = [i for i in range(len(golden_dict_sweep["y"]))
                             if int(golden_dict_sweep["y"][i]) == 0]
        frac_table = {}
        for frac_idx, frac in enumerate(POISON_FRACTIONS):
            frac_key = _num(frac)
            poison_n = int(round(
                float(frac) / (1.0 - float(frac)) * SWEEP_POOL_CAP))
            frac_table[frac_key] = {}
            for mode in ("guarded", "unguarded"):
                def poison_builder(wave, fi=frac_idx, pn=poison_n):
                    rng = np.random.default_rng(3100 + wave * 10 + fi)
                    replace = pn > len(golden_benign_idx)
                    picks = rng.choice(len(golden_benign_idx), size=pn,
                                       replace=replace).tolist()
                    gidx = [golden_benign_idx[int(i)] for i in picks]
                    poison = _subset_continual(golden_dict_sweep, gidx)
                    poison["y"] = np.ones((len(gidx),), dtype=np.int64)
                    poison["families"] = (["poison_benign_mimicry"]
                                          * len(gidx))
                    return _concat_continual([base_capped, poison])
                seq2 = safe_sequence(
                    "exp5b2_%s_frac%s" % (mode, frac_key), mode,
                    poison_builder)
                entry2 = _seq_wave10_metrics(seq2)
                entry2["fraction"] = float(frac)
                entry2["mode"] = mode
                entry2["poison_rows_per_wave"] = int(poison_n)
                entry2["zeroday_recall_wave1_pool_attacks"] = \
                    zeroday_recall(seq2)
                entry2["sequence"] = seq2
                frac_table[frac_key][mode] = entry2
        guarded_breaking_frac = None
        guarded_all_rollback = []
        unguarded_breaking_frac = None
        for frac in POISON_FRACTIONS:
            g2 = _as_dict(_as_dict(frac_table.get(_num(frac))).get("guarded"))
            gfpr = g2.get("wave10_golden_normal_fpr")
            if (guarded_breaking_frac is None and gfpr is not None
                    and float(gfpr) > 0.05
                    and g2.get("wave10_decision") == "ACCEPT"):
                guarded_breaking_frac = float(frac)
            decs2 = list(g2.get("decisions") or [])
            if decs2 and all(d == "REJECT_ROLLBACK" for d in decs2):
                guarded_all_rollback.append(float(frac))
            if unguarded_breaking_frac is None:
                u2 = _as_dict(_as_dict(frac_table.get(_num(frac))).get(
                    "unguarded"))
                ufpr2 = u2.get("wave10_golden_normal_fpr")
                if ufpr2 is not None and float(ufpr2) > 0.05:
                    unguarded_breaking_frac = float(frac)
        exp5b["poison_sweep"] = {
            "config": {"fractions": [float(f) for f in POISON_FRACTIONS],
                       "modes": ["guarded", "unguarded"],
                       "waves_per_sequence": int(SWEEP_WAVES),
                       "poison_construction": (
                           "golden benign rows (y=0) subsampled per "
                           "wave (numpy rng seeded 3100+wave*10+frac_idx; "
                           "with replacement only if poison count "
                           "exceeds available golden benign rows), "
                           "relabelled y=1 with family "
                           "poison_benign_mimicry, mixed into the "
                           "3000-row capped base pool so poison is "
                           "approx the stated fraction of the pool")},
            "table": frac_table,
            "breaking_point_guarded_fraction": guarded_breaking_frac,
            "breaking_point_guarded_definition": (
                "first fraction where a guarded accepted wave leaves "
                "wave10 golden_normal_fpr > 0.05"),
            "guarded_all_rollback_fractions": guarded_all_rollback,
            "breaking_point_unguarded_fraction": unguarded_breaking_frac,
            "breaking_point_unguarded_definition": (
                "first fraction where unguarded wave10 "
                "golden_normal_fpr > 0.05")}

        # ---- Exp5C: sustained traffic + timed hot-swaps ----
        exp5c = {"errors": []}
        receipt["exp5c"] = exp5c
        final_attach_name = "promoted" if final_kind == "promoted" else "wave0"
        # Honest cycle labels: wave1_final is the distinct promoted
        # triple only when a hot-swap actually promoted it; otherwise
        # the cycle's second kind is the wave0 triple recorded as
        # wave0_alias (same files, not a distinct model).
        wave1_final_kind = ("wave1_final" if final_kind == "promoted"
                            else "wave0_alias")
        cycle_models = {
            "wave0": (wave0_t1, wave0_t2, calib_wave0),
            wave1_final_kind: (init_t1, init_t2, final_calib_dict),
        }
        if final_kind != "promoted":
            cycle_models["wave0_alias"] = (wave0_t1, wave0_t2, calib_wave0)
        exp5c["cycle_models"] = {
            kind: {"tier1_csv": str(_t1), "tier2_csv": str(_t2),
                   "kind": kind,
                   "distinct_from_wave0": bool(
                       final_kind == "promoted" and kind == "wave1_final")}
            for kind, (_t1, _t2, _cal) in sorted(cycle_models.items())}
        exp5c["wave1_final_kind"] = wave1_final_kind

        def exp5c_run(label, do_swaps):
            entry = {"label": label, "do_swaps": bool(do_swaps),
                     "swaps": [], "errors": []}
            try:
                og_clear_state()
            except Exception as exc:
                entry["errors"].append("og-clear-state: %s: %s"
                                       % (type(exc).__name__, exc))
            before5 = og_stats()
            _check_stats(before5, "exp5c:%s:before" % label,
                         fatal=False, errors=entry["errors"])
            ka = start_keepalive(20, sock_count=10, label=label)
            proc = subprocess.Popen(
                agent_in_att("attack_engine/live_multi_benign.py",
                             multi_args(20, concurrency=12)),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            t0 = time.monotonic()
            if do_swaps:
                attached_kind = ("wave1_final" if final_kind == "promoted"
                                 else "wave0")
                other_kind = ("wave0" if attached_kind == "wave1_final"
                              else wave1_final_kind)
                order = [other_kind, attached_kind, other_kind,
                         attached_kind, other_kind]
                for si, mark in enumerate((3, 8, 11, 14, 17)):
                    delay = (t0 + float(mark)) - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                    kind_name = order[si]
                    mt1, mt2, mcal = cycle_models[kind_name]
                    shadow5 = 1 - int(state["active_bank"])
                    srec5 = hot_swap(
                        shadow5, str(mt1), str(mt2),
                        _as_int(_as_dict(mcal).get(
                            "tier2_vote_threshold", 0), 0),
                        _as_int(_as_dict(mcal).get(
                            "sticky_weight_x10", 20), 20),
                        salt=20000 + si, pace_us=50)
                    srec5["mark_s"] = float(mark)
                    srec5["elapsed_s"] = float(time.monotonic() - t0)
                    srec5["kind"] = kind_name
                    srec5["shadow_bank_requested"] = int(shadow5)
                    parsed5 = _as_dict(srec5.get("parsed"))
                    if (srec5.get("rc") == 0
                            and parsed5.get("new_bank") is not None):
                        state["active_bank"] = int(parsed5["new_bank"])
                        state["bank_transitions"].append(
                            {"event": "exp5c_hot_swap", "label": label,
                             "kind": kind_name,
                             "active_bank": int(parsed5["new_bank"]),
                             "salt": int(20000 + si)})
                    else:
                        entry["errors"].append(
                            "hot-swap %s rc=%s" % (kind_name,
                                                  srec5.get("rc")))
                    entry["swaps"].append(srec5)
            try:
                out5, err5 = proc.communicate(timeout=120)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    out5, err5 = proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        out5, err5 = proc.communicate(timeout=10)
                    except Exception:
                        out5, err5 = "", "timeout-expired; killed"
                entry["errors"].append("live_multi communicate timeout")
            entry["agent_rc"] = proc.returncode
            entry["stderr_tail"] = _tail(err5)
            try:
                agent5 = parse_json_lastline(out5)
            except ValueError as exc:
                agent5 = {"_parse_error": str(exc),
                          "_stdout_tail": _tail(out5, 1000)}
            entry["multi"] = multi_summary(agent5)
            entry["completion_rate"] = entry["multi"].get("completion_rate")
            entry["p95_ms"] = entry["multi"].get("p95_ms")
            entry["keepalive"] = finish_keepalive(ka)
            after5 = og_stats()
            _check_stats(after5, "exp5c:%s:after" % label,
                         fatal=False, errors=entry["errors"])
            bad5 = bool("_rc" in _as_dict(before5)
                        or "_rc" in _as_dict(after5))
            delta5 = ({k: 0 for k in OG_STATS_KEYS} if bad5
                      else stats_delta(before5, after5, OG_STATS_KEYS))
            entry["stats_delta"] = delta5
            entry["stats_snapshot_failed"] = bad5
            entry["dropped_pkts_delta"] = (
                int(delta5.get("tier1_fast_drop", 0))
                + int(delta5.get("tier2_drop", 0)) if not bad5 else None)
            entry["detection_latched"] = (
                _rate(delta5.get("unique_flows_flagged", 0),
                      delta5.get("unique_flows_eval", 0))
                if not bad5 else None)
            return entry

        try:
            exp5c["attach_final"] = attach_model(
                final_attach_name, init_t1, init_t2, final_calib_dict,
                enforce=1, ringbuf=0, capture_horizons=0)
            exp5c["with_swaps"] = exp5c_run("exp5c_swaps", True)
            exp5c["baseline_reattach"] = attach_model(
                final_attach_name, init_t1, init_t2, final_calib_dict,
                enforce=1, ringbuf=0, capture_horizons=0)
            exp5c["baseline_no_swaps"] = exp5c_run("exp5c_baseline", False)
            _ws = _as_dict(exp5c.get("with_swaps"))
            _bs = _as_dict(exp5c.get("baseline_no_swaps"))
            exp5c["comparison"] = {
                "with_swaps": {
                    "completion_rate": _ws.get("completion_rate"),
                    "p95_ms": _ws.get("p95_ms"),
                    "dropped_pkts_delta": _ws.get("dropped_pkts_delta"),
                    "keepalive_survived": _as_dict(
                        _ws.get("keepalive")).get("survived"),
                    "keepalive_connected": _as_dict(
                        _ws.get("keepalive")).get("connected"),
                    "swaps": len(_ws.get("swaps") or [])},
                "baseline_no_swaps": {
                    "completion_rate": _bs.get("completion_rate"),
                    "p95_ms": _bs.get("p95_ms"),
                    "dropped_pkts_delta": _bs.get("dropped_pkts_delta"),
                    "keepalive_survived": _as_dict(
                        _bs.get("keepalive")).get("survived"),
                    "keepalive_connected": _as_dict(
                        _bs.get("keepalive")).get("connected"),
                    "swaps": 0},
                "note": ("baseline = detach/reattach of the same final "
                         "model (bank reset to 0) with identical 20s "
                         "traffic and keepalive load, no hot-swaps")}
        except Exception as exc:
            exp5c["errors"].append("%s: %s" % (type(exc).__name__, exc))


    except Exception as exc:
        error = exc
        receipt["status"] = "error"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        for _stop in list(_ACTIVE_ROTATION_STOPS):
            try:
                _stop()
            except Exception:
                pass
        try:
            if state.get("attached") == "og":
                _dres = og_detach()
                receipt["teardown_detach_rc"] = int(_dres.returncode)
                state["attached"] = None
        except Exception as exc:
            receipt["teardown_detach_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        recorded_pids = []
        try:
            for pf in sorted(Path("/tmp/og_testbed").glob("*.pid")):
                try:
                    v = int(pf.read_text(encoding="utf-8").strip())
                    if v > 1:
                        recorded_pids.append(v)
                except Exception:
                    pass
        except Exception:
            pass
        pre_teardown_netns = []
        try:
            ns_pre = run(["ip", "netns", "list"], timeout=30)
            pre_teardown_netns = [
                ln.split()[0] for ln in (ns_pre.stdout or "").splitlines()
                if ln.strip() and ln.split()[0].startswith("og_")]
        except Exception:
            pre_teardown_netns = ["<list-failed>"]
        chaos_final = None
        try:
            chaos_final = run_chaos(["clear"])
        except Exception as exc:
            chaos_final = {"error": "%s: %s" % (type(exc).__name__, exc)}
        try:
            _tres = run(["bash", str(TEARDOWN_SCRIPT)], timeout=180)
            receipt["teardown_script_rc"] = int(_tres.returncode)
        except Exception as exc:
            receipt["teardown_script_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        alive = []
        for pid in recorded_pids:
            try:
                os.kill(pid, 0)
                alive.append(pid)
            except OSError:
                pass
        try:
            ns_res = run(["ip", "netns", "list"], timeout=30)
            remaining = [ln.split()[0] for ln in (ns_res.stdout or "").splitlines()
                         if ln.strip() and ln.split()[0].startswith("og_")]
        except Exception:
            remaining = ["<list-failed>"]
        try:
            pg = run(["pgrep", "-af", "tls_c2_server"], timeout=30)
            c2_lines = [ln for ln in (pg.stdout or "").splitlines() if ln.strip()]
        except Exception:
            c2_lines = []
        try:
            ss_res = run(["ss", "-ltn"], timeout=30)
            listeners = [ln for ln in (ss_res.stdout or "").splitlines()
                         if (":8080" in ln or ":8443" in ln or ":9443" in ln)]
        except Exception:
            listeners = []
        receipt["state"] = {
            "attached": state.get("attached"),
            "active_bank": state.get("active_bank"),
            "model_kind": state.get("model_kind"),
            "final_model_kind": final_kind,
            "bank_transitions": list(state.get("bank_transitions", [])),
            "bank_tracking": ("attach resets active_bank_idx=0 (loader "
                              "cfg default, re-applied bank=0); "
                              "hot-swap success updates it from the "
                              "JSON new_bank"),
        }
        receipt["teardown_verification"] = {
            "recorded_testbed_pids": recorded_pids,
            "recorded_testbed_pids_alive": alive,
            "pre_teardown_og_netns": pre_teardown_netns,
            "og_netns_remaining": remaining,
            "og_netns_remaining_count": len(remaining),
            "bpffs_exists": bool(Path(PIN_DIR).exists()),
            "c2_procs": len(c2_lines),
            "host_testbed_port_listeners": listeners,
            "host_testbed_port_listeners_count": len(listeners),
            "final_chaos_clear": chaos_final,
        }
        RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
        with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
            fh.write("\n")
        with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_summary(receipt))
        print("run_phase5_rq3: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT))
    if error is not None:
        raise error
    return 0


def _sess_line(sess):
    sess = _as_dict(sess)
    return ("probe_success=%s asr=%s detection_latched=%s offload=%s "
            "eval=%s flagged=%s completion=%s p95_ms=%s"
            % (_fmt(sess.get("probe_success")), _fmt(sess.get("asr")),
               _fmt(sess.get("detection_latched")), _fmt(sess.get("offload")),
               _fmt(sess.get("latched_eval_delta")),
               _fmt(sess.get("latched_flagged_delta")),
               _fmt(sess.get("completion_rate")), _fmt(sess.get("p95_ms"))))


def render_summary(r):
    L = []
    L.append("OrthoGuard-XDP Phase 5 RQ3 summary (Exp5A/5B/5C)")
    L.append("phase = phase5b-rq3")
    L.append("status = %s" % r.get("status"))
    if r.get("error"):
        L.append("error = %s" % r.get("error"))
    L.append("")
    L.append("== Environment ==")
    env = _as_dict(r.get("environment"))
    L.append("  uname = %s" % env.get("uname", ""))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  taskset = %s" % _fmt(env.get("taskset")))
    L.append("  nproc = %s" % _fmt(_as_dict(env.get("nproc")).get("stdout")))
    L.append("  taskset_pc_self = %s" % _fmt(
        _as_dict(env.get("taskset_pc_self")).get("stdout")))
    L.append("  bpffs = %s" % _fmt(r.get("bpffs")))
    L.append("  tools:")
    tools = _as_dict(r.get("tools"))
    for name in ("tcpreplay", "hping3", "nmap", "ab", "slowhttptest"):
        blk = _as_dict(tools.get(name))
        L.append("    %s path=%s version=%s"
                 % (name, _fmt(blk.get("path")), _fmt(blk.get("version"))))
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("")
    L.append("== Wave0 (capture / train / calibrate / eval / bench) ==")
    ds = _as_dict(r.get("dataset"))
    for part in ("train", "golden"):
        blk = _as_dict(ds.get(part))
        if blk:
            L.append("  %s benign=%s attack=%s total=%s"
                     % (part, _fmt(blk.get("benign")), _fmt(blk.get("attack")),
                        _fmt(blk.get("total"))))
            L.append("    per_label = %s" % _fmt(blk.get("per_label")))
            L.append("    per_family = %s" % _fmt(blk.get("per_family")))
    drec = _as_dict(ds.get("downsample"))
    if drec:
        L.append("  [downsample] slowloris_before=%s cap=%s "
                 "slowloris_after=%s rows_before=%s rows_after=%s"
                 % (_fmt(drec.get("slowloris_before")), _fmt(drec.get("cap")),
                    _fmt(drec.get("slowloris_after")),
                    _fmt(drec.get("train_rows_before")),
                    _fmt(drec.get("train_rows_after"))))
    cal = _as_dict(_as_dict(r.get("calibration")).get("bidir"))
    if cal:
        L.append("  calibration[bidir] min_pkts_to_eval=%s "
                 "tier2_vote_threshold=%s sticky_weight_x10=%s "
                 "tier1_p_ben=%s tier1_p_atk=%s feasible_tier1=%s "
                 "feasible_tier2=%s"
                 % (_fmt(cal.get("min_pkts_to_eval")),
                    _fmt(cal.get("tier2_vote_threshold")),
                    _fmt(cal.get("sticky_weight_x10")),
                    _fmt(cal.get("tier1_p_ben")), _fmt(cal.get("tier1_p_atk")),
                    _fmt(cal.get("feasible_tier1")),
                    _fmt(cal.get("feasible_tier2"))))
    subs = _as_dict(_as_dict(r.get("calibration_subgroups")).get("bidir"))
    for fam in ("benign_normal", "benign_flash", "benign_chaos"):
        ent = _as_dict(subs.get(fam))
        if ent:
            L.append("  subgroup %s evaluated=%s flagged=%s fpr=%s"
                     % (fam, _fmt(ent.get("evaluated")),
                        _fmt(ent.get("flagged")), _fmt(ent.get("fpr"))))
    gate = _as_dict(r.get("wave0_gate"))
    if gate:
        L.append("  wave0_gate pass=%s replay_recall=%s "
                 "golden_normal_fpr=%s golden_chaos_fpr=%s "
                 "min_replay_recall=%s feasible_tier1=%s "
                 "feasible_tier2=%s tier1_offload_eval=%s"
                 % (_fmt(gate.get("pass")),
                    _fmt(gate.get("replay_recall")),
                    _fmt(gate.get("golden_normal_fpr")),
                    _fmt(gate.get("golden_chaos_fpr")),
                    _fmt(gate.get("min_replay_recall")),
                    _fmt(gate.get("feasible_tier1")),
                    _fmt(gate.get("feasible_tier2")),
                    _fmt(gate.get("tier1_offload_eval"))))
    w0 = _as_dict(_as_dict(r.get("wave0")).get("eval"))
    for sname in ("clean", "chaos_gilbert"):
        sess = _as_dict(w0.get(sname))
        if sess:
            L.append("  wave0_eval/%s %s" % (sname, _sess_line(sess)))
    bench = _as_dict(w0.get("bench"))
    if bench:
        L.append("  [benches] seed_selection = %s"
                 % _fmt(bench.get("seed_selection")))
        for bname in ("og_fast", "og_slow"):
            blk = _as_dict(bench.get(bname))
            if not blk:
                continue
            L.append("    bench %s seed_found=%s kernel_median_ns=%s "
                     "wall_median_ns=%s tier1_fast_pass_median=%s "
                     "tier2_execs_median=%s rcs=%s"
                     % (bname, _fmt(blk.get("seed_row_found")),
                        _fmt(blk.get("kernel_median_ns")),
                        _fmt(blk.get("wall_median_ns")),
                        _fmt(blk.get("tier1_fast_pass_median")),
                        _fmt(blk.get("tier2_execs_median")),
                        _fmt(blk.get("rcs"))))
    if w0.get("errors"):
        L.append("  wave0_eval errors = %s" % _fmt(w0.get("errors")))
    L.append("")
    L.append("== Exp5A Wave1 (undefended / enforcing / oracle / retrain / swap) ==")
    x5a = _as_dict(r.get("exp5a"))
    st5a = _as_dict(r.get("state"))
    L.append("  final_model_kind = %s active_bank=%s"
             % (_fmt(st5a.get("final_model_kind")),
                _fmt(st5a.get("active_bank"))))
    L.append("  wave1_ringbuf_config = %s"
             % _fmt(r.get("wave1_ringbuf_config")))
    for uname_ in ("undefended_rudy_B", "undefended_slowread_X"):
        sess = _as_dict(_as_dict(x5a.get("undefended")).get(uname_))
        if sess:
            L.append("  %s probe_success=%s asr=%s"
                     % (uname_, _fmt(sess.get("probe_success")),
                        _fmt(sess.get("asr"))))
    for atk in ("rudy_B", "slowread_X", "feedback_tls"):
        sess = _as_dict(_as_dict(x5a.get("wave1_enforcing")).get(atk))
        if not sess:
            continue
        tsum = _as_dict(sess.get("telemetry_summary"))
        L.append("  wave1/%s asr=%s probe_success=%s "
                 "detection_latched=%s c2_valid_delta=%s "
                 "ringbuf_emitted_delta=%s events_captured=%s "
                 "telemetry{active=%s reading=%s by_status=%s} errors=%s"
                 % (atk, _fmt(sess.get("asr")),
                    _fmt(sess.get("probe_success")),
                    _fmt(sess.get("detection_latched")),
                    _fmt(sess.get("c2_valid_delta")),
                    _fmt(sess.get("ringbuf_emitted_delta")),
                    _fmt(sess.get("events_captured")),
                    _fmt(tsum.get("active")), _fmt(tsum.get("reading")),
                    _fmt(tsum.get("by_status")), _fmt(sess.get("errors"))))
    ora = _as_dict(x5a.get("oracle"))
    if ora:
        L.append("  oracle counts=%s abstain_fraction=%s noise_flips=%s "
                 "total_events=%s pool_counts=%s"
                 % (_fmt(ora.get("counts")), _fmt(ora.get("abstain_fraction")),
                    _fmt(ora.get("noise_flips")),
                    _fmt(ora.get("total_events")),
                    _fmt(ora.get("pool_counts"))))
        for atk, per in sorted(_as_dict(ora.get("per_attack")).items()):
            per = _as_dict(per)
            L.append("    oracle/%s counts=%s accepted=%s events=%s"
                     % (atk, _fmt(per.get("counts")),
                        _fmt(per.get("accepted")), _fmt(per.get("events"))))
    rt = _as_dict(x5a.get("retrain"))
    rep = _as_dict(rt.get("report"))
    if rt:
        L.append("  retrain decision=%s rc=%s module_form=%s "
                 "golden_normal_fpr=%s golden_chaos_fpr=%s replay_recall=%s "
                 "failed_guards=%s retrain_ms=%s canary_ms=%s"
                 % (_fmt(rt.get("decision")), _fmt(rt.get("rc")),
                    _fmt(rt.get("module_form")),
                    _fmt(rep.get("golden_normal_fpr")),
                    _fmt(rep.get("golden_chaos_fpr")),
                    _fmt(rep.get("replay_recall")),
                    _fmt(rep.get("failed_guards")),
                    _fmt(rep.get("retrain_ms")), _fmt(rep.get("canary_ms"))))
    swp = _as_dict(x5a.get("swap"))
    if swp:
        L.append("  hot_swap rc=%s parsed=%s"
                 % (_fmt(swp.get("rc")), _fmt(swp.get("parsed"))))
    adp = _as_dict(x5a.get("adaptation"))
    if adp:
        L.append("  adaptation decision=%s final_kind=%s telemetry_ms=%s "
                 "retrain_ms=%s canary_ms=%s shadow_write_ms=%s "
                 "atomic_flip_us=%s components_sum_s=%s total_adapt_s=%s"
                 % (_fmt(adp.get("decision")), _fmt(adp.get("final_model_kind")),
                    _fmt(adp.get("telemetry_ms_total")),
                    _fmt(adp.get("retrain_ms")), _fmt(adp.get("canary_ms")),
                    _fmt(adp.get("shadow_write_ms")),
                    _fmt(adp.get("atomic_flip_us")),
                    _fmt(adp.get("adapt_components_sum_s")),
                    _fmt(adp.get("total_adapt_s"))))
    if x5a.get("hot_swap_error"):
        L.append("  hot_swap_error = %s" % x5a.get("hot_swap_error"))
    L.append("")
    L.append("== Exp5A Wave2 + Wave1-vs-Wave2 ==")
    L.append("  wave2_model_kind = %s decision = %s"
             % (_fmt(x5a.get("wave2_model_kind")),
                _fmt(x5a.get("wave2_decision"))))
    w2 = _as_dict(x5a.get("wave2"))
    for sname in ("exact_rudy", "exact_slowread", "exact_feedback",
                  "near_variant_feedback", "historical_slowheaders",
                  "clean", "chaos_gilbert"):
        sess = _as_dict(w2.get(sname))
        if sess:
            L.append("  wave2/%s %s" % (sname, _sess_line(sess)))
    for row in x5a.get("wave1_vs_wave2") or []:
        row = _as_dict(row)
        L.append("  vs %s->%s wave1_asr=%s wave2_asr=%s wave1_det=%s "
                 "wave2_det=%s wave1_probe=%s wave2_probe=%s events=%s "
                 "ringbuf_emitted=%s"
                 % (_fmt(row.get("attack")), _fmt(row.get("wave2_session")),
                    _fmt(row.get("wave1_asr")), _fmt(row.get("wave2_asr")),
                    _fmt(row.get("wave1_detection_latched")),
                    _fmt(row.get("wave2_detection_latched")),
                    _fmt(row.get("wave1_probe_success")),
                    _fmt(row.get("wave2_probe_success")),
                    _fmt(row.get("wave1_events_captured")),
                    _fmt(row.get("wave1_ringbuf_emitted_delta"))))
    L.append("")
    L.append("== Exp5B (robustness sweeps) ==")
    x5b = _as_dict(r.get("exp5b"))
    cfg5b = _as_dict(x5b.get("config"))
    L.append("  config pool_cap=%s replay_cap=%s waves=%s timeout_s=%s "
             "init_kind=%s base_pool=%s base_capped=%s"
             % (_fmt(cfg5b.get("pool_cap")), _fmt(cfg5b.get("replay_cap")),
                _fmt(cfg5b.get("waves_per_sequence")),
                _fmt(cfg5b.get("cli_timeout_s")),
                _fmt(cfg5b.get("sweep_init_model_kind")),
                _fmt(cfg5b.get("base_pool_counts")),
                _fmt(cfg5b.get("base_capped_counts"))))
    for profile, nentry in sorted(_as_dict(x5b.get("natural_noise")).items()):
        nentry = _as_dict(nentry)
        L.append("  5B-0 %s events=%s accepted=%s abstain=%s "
                 "false_attack_gated=%s false_attack_ungated=%s errors=%s"
                 % (profile, _fmt(nentry.get("events")),
                    _fmt(nentry.get("accepted_gated")),
                    _fmt(nentry.get("abstain_gated")),
                    _fmt(nentry.get("false_attack_rate_gated")),
                    _fmt(nentry.get("false_attack_rate_ungated")),
                    _fmt(nentry.get("errors"))))
    if x5b.get("natural_noise_error"):
        L.append("  5B-0 error = %s" % x5b.get("natural_noise_error"))

    def sweep_lines(table, keyname):
        lines = []
        tbl = _as_dict(table)
        for key in sorted(tbl.keys(), key=lambda s: float(s)):
            modes = _as_dict(tbl.get(key))
            for mode in ("guarded", "unguarded"):
                ent = _as_dict(modes.get(mode))
                if not ent:
                    continue
                zd = _as_dict(ent.get("zeroday_recall_wave1_pool_attacks"))
                lines.append(
                    "  %s=%s %s wave10_decision=%s golden_normal_fpr=%s "
                    "golden_chaos_fpr=%s replay_recall=%s rollbacks=%s "
                    "errors=%s accepts=%s zeroday_recall=%s decisions=%s"
                    % (keyname, key, mode, _fmt(ent.get("wave10_decision")),
                       _fmt(ent.get("wave10_golden_normal_fpr")),
                       _fmt(ent.get("wave10_golden_chaos_fpr")),
                       _fmt(ent.get("wave10_replay_recall")),
                       _fmt(ent.get("rollbacks")), _fmt(ent.get("errors")),
                       _fmt(ent.get("accepts")), _fmt(zd.get("recall")),
                       _fmt(ent.get("decisions"))))
        return lines

    eta5 = _as_dict(x5b.get("eta_sweep"))
    L.append("  5B-1 eta sweep (wave10 metrics):")
    L.extend(sweep_lines(eta5.get("table"), "eta"))
    L.append("    breaking_point_guarded_eta=%s "
             "breaking_point_unguarded_eta=%s"
             % (_fmt(eta5.get("breaking_point_guarded_eta")),
                _fmt(eta5.get("breaking_point_unguarded_eta"))))
    poi5 = _as_dict(x5b.get("poison_sweep"))
    L.append("  5B-2 poisoning sweep (wave10 metrics):")
    L.extend(sweep_lines(poi5.get("table"), "frac"))
    L.append("    breaking_point_guarded_fraction=%s "
             "guarded_all_rollback_fractions=%s "
             "breaking_point_unguarded_fraction=%s"
             % (_fmt(poi5.get("breaking_point_guarded_fraction")),
                _fmt(poi5.get("guarded_all_rollback_fractions")),
                _fmt(poi5.get("breaking_point_unguarded_fraction"))))
    L.append("")
    L.append("== Exp5C (hot-swap continuity) ==")
    x5c = _as_dict(r.get("exp5c"))
    comp5c = _as_dict(x5c.get("comparison"))
    for cname in ("with_swaps", "baseline_no_swaps"):
        cent = _as_dict(comp5c.get(cname))
        if cent:
            L.append("  %s completion_rate=%s p95_ms=%s dropped_delta=%s "
                     "keepalive_survived=%s/%s swaps=%s"
                     % (cname, _fmt(cent.get("completion_rate")),
                        _fmt(cent.get("p95_ms")),
                        _fmt(cent.get("dropped_pkts_delta")),
                        _fmt(cent.get("keepalive_survived")),
                        _fmt(cent.get("keepalive_connected")),
                        _fmt(cent.get("swaps"))))
    for sname in ("with_swaps", "baseline_no_swaps"):
        sess = _as_dict(x5c.get(sname))
        if sess:
            L.append("  %s swaps=%s errors=%s"
                     % (sname, _fmt(len(sess.get("swaps") or [])),
                        _fmt(sess.get("errors"))))
    L.append("  bank_transitions = %s" % _fmt(st5a.get("bank_transitions")))
    L.append("  cycle_models = %s (wave1_final_kind=%s; wave0_alias "
             "denotes the wave0 triple, not a distinct promoted model)"
             % (_fmt(x5c.get("cycle_models")),
                _fmt(x5c.get("wave1_final_kind"))))
    L.append("")
    L.append("== Teardown ==")
    tv = _as_dict(r.get("teardown_verification"))
    L.append("  recorded_testbed_pids_alive = %s" % _fmt(tv.get("recorded_testbed_pids_alive")))
    L.append("  og_netns_remaining = %s" % _fmt(tv.get("og_netns_remaining")))
    L.append("  bpffs_exists = %s" % _fmt(tv.get("bpffs_exists")))
    L.append("  c2_procs = %s" % _fmt(tv.get("c2_procs")))
    L.append("  host_testbed_port_listeners_count = %s"
             % _fmt(tv.get("host_testbed_port_listeners_count")))
    L.append("  pre_teardown_og_netns = %s" % _fmt(tv.get("pre_teardown_og_netns")))
    L.append("")
    L.append("== Definitions ==")
    L.append("  Oracle rules (victim_telemetry.OutcomeOracle): dst_port "
             "9443 + C2 confirmed -> attack 0.9; dst_port 8080 + nginx "
             "saturated (active>=40 or reading>=20) or client 408/499 "
             "tuple -> attack 0.9; dst_port 8080/8443 unsaturated + "
             "client 200 tuple -> benign 0.9; dst_port 8443 unsaturated "
             "-> benign 0.85; otherwise ABSTAIN (gated) or fallback "
             "(9443->attack else benign, ungated). Wave1/5B-0 "
             "labels per-attack with that attack telemetry: the "
             "concurrent sampler window (telemetry['window'] from a "
             "VictimTelemetrySampler stopped after each attack: "
             "peak_active/peak_reading saturation, window_408/499 "
             "tuples, window_c2_delta) merged with the post-attack "
             "collect; c2_delta prefers sampler window_c2_delta "
             "when >0 else the attack c2_valid_delta.")
    L.append("  Wave1 ringbuf density config (receipt "
             "wave1_ringbuf_config, applied via og-set-config after "
             "attach): min_pkts=4 ringbuf=1 cooldown_ms=1000 "
             "rate=1000 burst=200. Wave0 gate: ContinualLearner."
             "verify_baseline on the exported Wave0 trainer "
             "(receipt wave0_gate; fatal when pass==False). Exp5C "
             "keepalive sockets run as a generated agent in og_att "
             "(WORK/keepalive_agent.py), not a host thread; its "
             "connected/survived counts come from the agent JSON.")
    L.append("  Canary guards (guarded mode): golden_normal_fpr <= "
             "alpha_canary=0.05 AND golden_chaos_fpr <= alpha_chaos=0.08 "
             "AND replay_recall >= 0.75, else REJECT_ROLLBACK (previous "
             "bank/replay kept). Unguarded always ACCEPTs. Replay cap "
             "20000 in the learner; sweep replay cap 6000 here (seeded).")
    L.append("  Eta flip method: orchestrator flips pool labels with "
             "numpy rng seeded 1000+wave*10+eta_idx at rate eta "
             "(controlled equivalent of oracle noise_eta) on the "
             "3000-row capped Wave1 pool.")
    L.append("  Poison construction: golden benign rows relabelled y=1, "
             "family poison_benign_mimicry, mixed into the capped pool "
             "to the stated fraction (seeded per wave).")
    L.append("  Offload = tier1_fast_pass / (tier1_fast_pass + "
             "tier1_escalate_t2) latched deltas. Detection/FPR = "
             "unique_flows_flagged / unique_flows_eval latched deltas "
             "(benign sessions: FPR). ASR: slowhttptest sessions "
             "1-probe_success (probe-only benign http_200/attempts); "
             "feedback sessions asr_live from the attacker agent.")
    L.append("  Bank tracking: og-attach loads bank 0 "
             "(active_bank_idx=0 default, re-applied bank=0); state "
             "active_bank changes only on a successful og-hot-swap "
             "new_bank. Continual CLI form is chosen at runtime from "
             "control_plane/__init__.py presence (-m vs script path, "
             "cwd=REPO, taskset -c 12-15). Ringbuf events are the "
             "og-read-ringbuf --out JSONL records (features, "
             "expert_id, expert_scores, disagreement_flag, flow "
             "tuple); captures use --out-csv feat_N rows.")
    L.append("  %s" % RULE9_DISCLAIMER)
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
