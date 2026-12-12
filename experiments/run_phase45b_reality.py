#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 4.5B reality-evaluation orchestrator.

Sequence: multi-horizon live capture (enforce=0, bidir=1,
capture_horizons=1, min_pkts=5) via og-read-ringbuf feat_N rows from
real-PCAP replay (tcpreplay), live benign/flash, chaos-profile benign
(gilbert_burst / ecmp_reorder with --lan-drop-pct 25), slow-header,
ab flood, hping3 SYN and baseline TLS C2 sessions -> slow_headers
canonical downsampling -> train Vanilla / AdvTrain (12 ingress
features) and OG-Bidir / OG-Unidir cascades (18 features) ->
flow-grouped FPR-constrained calibration on heldout
(calibrate(..., flow_keys=..., alpha_fpr=0.05)) -> calibration-aware
parity gate (control_plane/test_phase45b_trainer.py) -> Exp1 reality
grid (4 defenses x 5 benign/chaos/flash scenarios + seeded benches)
-> Exp2 known/zero-day attacks with pooled precision/recall/F1/MCC
-> Exp3 live-feedback Pareto (budgets B0..B4) -> Exp4 combined
gauntlet (chaos + slowheaders + fragmented nmap + hping + flash
benign + probe + evasive TLS C2). Teardown always runs in finally.

Calibration constraint note (resolved by reading the CURRENT
control_plane/ortho_trainer.py calibrate()): tier-1 feasibility uses
per-family fastdrop FPR for the exact family labels "benign_normal"
and "benign_3g" only (<=0.01 each), and tier-2 feasibility uses
combined-cascade FPR <= alpha_fpr on those same two exact labels
only. Other benign_* labels (benign_real, benign_flash,
benign_chaos) are NOT calibration constraints: they fall into the
benign_normal bucket only inside family_sample_weights (fit
weighting), not inside calibrate(). Post-calibration heldout
subgroup FPRs for benign_real / benign_normal / benign_flash /
benign_chaos are therefore recorded separately (receipt key
calibration_subgroups) and no pooled-FPR claim is made for them.

Admission note: Exp1 and Exp3 OG eval attaches use admission=1
(threshold 1 = CMS gate off, every SYN admitted) so cascade
FPR/offload/Pareto numbers are not confounded by admission
filtering. Exp2 and Exp4 OG attaches use admission=2 (CMS gate on)
with a background og-rotate-cms thread (every 2s) active during the
OG sessions, per the Phase 4.5B spec.

Detection/FPR use LATCHED lifetime counters (unique_flows_eval /
unique_flows_flagged deltas per session). ASR definitions per attack
type and the pooled P/R/F1/MCC pool sources are documented in the
summary Definitions section. Helpers are copy-adapted from
experiments/run_phase45a_verify.py (og_attach frag/lan kwargs,
og_detach, _stats_snapshot checked, stats_delta with the Phase 4.5A
OG keys, session_agents, chaos via testbed/chaos_profiles.sh,
teardown + leftover verify, summary pattern) and
experiments/run_phase4b_rq2.py (ringbuf-consumer capture lifecycle,
calibrate with flow_keys, seeded og-bench selection + bench_trials
medians, c2 snapshot/delta, eval-session stats/dump pattern,
downsample canonical *_base mapping); this module imports neither.

Failure policy: setup, attach, train, parity and capture (incl. the
ringbuf consumer) failures are fatal (status=error in the receipt,
teardown still runs in finally, receipts are still written, then
the error is raised). Eval/external-tool failures (agent rc, dump
rc, bench rc, stats-snapshot _rc during eval windows) are recorded
in the receipt and collection continues. The one capture exception:
hping_syn capture rows==0 is recorded non-fatal (hping3 SYN flood
may create no completed ringbuf snapshots); every other capture
with 0 rows or a nonzero agent rc is fatal.

Receipts: docs/receipts/phase4.5b-reality-eval.json,
docs/receipts/phase4.5b-reality-summary.txt and
docs/receipts/phase4.5b-parity-check.txt.
"""

import csv
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "control_plane"))
import baselines  # noqa: E402
import ortho_trainer as ot  # noqa: E402

VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_phase45b")
MODELS_DIR = REPO / "models" / "phase45b"
DATASETS = REPO / "datasets" / "real_pcaps"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
VANILLA_OBJ = LOADER_DIR / "vanilla_xdp.bpf.o"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
CHAOS_SCRIPT = REPO / "testbed" / "chaos_profiles.sh"
PARITY_SCRIPT = REPO / "control_plane" / "test_phase45b_trainer.py"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase4.5b-reality-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase4.5b-reality-summary.txt"
PARITY_TXT = REPO / "docs" / "receipts" / "phase4.5b-parity-check.txt"
C2_STATS_PATH = "/tmp/og_testbed/c2_stats.json"

VICTIM_IP = "10.10.2.2"
SRC_NORMAL = "10.10.1.2"
SRC_3G = "10.10.1.3"
SEED = "42"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

BENCH_REPEATS = 100000
BENCH_TRIALS = 5
ALPHA_FPR = 0.05
ROTATE_INTERVAL_S = 2.0
BUDGETS_ALL = ("B0", "B1", "B2", "B3", "B4")
BUDGETS_BASELINE = ("B0", "B2", "B4")
NMAP_PORTS = "8080,8443,9443,22,80,443"
EXP1_SCENARIOS = ("clean", "flash", "gilbert_burst", "ecmp_reorder",
                  "severe_chaos")
CHAOS_PROFILES = ("gilbert_burst", "ecmp_reorder", "severe_chaos")

# Copy-adapted from run_phase45a_verify.py OG_STATS_KEYS (Phase 4B
# keys plus ipv4_frag_pkts / ipv4_frag_dropped /
# lan_reply_dropped_asym appended).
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
# Phase-1 vanilla keys (copy from run_phase4b_rq2.py).
VANILLA_STATS_KEYS = [
    "rx_pkts", "pass_pkts", "drop_pkts", "flow_creates", "flow_evals",
    "bypass_pkts", "unique_flows_eval", "unique_flows_flagged",
    "flow_flag_latched",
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


def run(cmd, timeout=120):
    return subprocess.run([str(c) for c in cmd], capture_output=True,
                          text=True, timeout=timeout)


def run_capture(cmd, timeout=120):
    """run() that converts TimeoutExpired into a recorded result."""
    try:
        res = run(cmd, timeout=timeout)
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
    return ["ip", "netns", "exec", "og_att", VENV_PY,
            str(REPO / script)] + [str(a) for a in args]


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
    """benign_traffic.py args (--source-ip singular; copy from 4B)."""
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


# Copy-adapted from run_phase45a_verify.py SET_CONFIG_FLAGS (Phase 4B
# flags extended with --frag-policy / --lan-drop-pct / --victim-ip;
# og_set_config only emits flags whose kwarg is present and not None).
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


def vanilla_clear():
    res = loader("clear-flows", PIN_DIR, timeout=60)
    if res.returncode != 0:
        raise RuntimeError("clear-flows failed rc=%d: %s"
                           % (res.returncode, (res.stderr or "")[-2000:]))


def og_attach(enforce=0, bidir=0, victim_ip="10.10.2.2",
              frag_policy=None, lan_drop_pct=None, admission=1,
              min_pkts=5, ringbuf=0, force_t2=0,
              tier1_model=None, tier2_model=None,
              tier2_threshold=None, sticky_weight_x10=None,
              capture_horizons=None):
    """og-attach copy-adapted from run_phase45a_verify.py, extended
    with tier2_threshold / sticky_weight_x10 / capture_horizons
    kwargs. Verified against data_plane/og_loader.c: the og-attach
    option parser accepts --tier2-threshold and --sticky-weight-x10
    (parser branches on those exact strings; the usage *string*
    for og-attach omits them but og-set-config lists/sticky uses
    the same flag spellings), --admission, --frag-policy (0..2),
    --lan-drop-pct and --capture-horizons. Callers also re-apply
    threshold/sticky/min_pkts via og-set-config after attach
    (4B attach_defense pattern), so calibration does not depend
    solely on the attach-time flags."""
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


def vanilla_attach(model_path):
    return loader("attach", WAN_IF, str(VANILLA_OBJ), PIN_DIR,
                  "--enforce", "1", "--min-pkts", "4",
                  "--victim-ip", VICTIM_IP,
                  "--model", str(model_path), timeout=180)


def vanilla_detach():
    return loader("detach", WAN_IF, PIN_DIR, timeout=60)


def _stats_snapshot(kind):
    if kind == "og":
        res = og_loader("og-stats", PIN_DIR, timeout=30)
    else:
        res = loader("stats", PIN_DIR, timeout=30)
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


def vanilla_stats():
    return _stats_snapshot("vanilla")


def _check_stats(snap, label, fatal=True, errors=None):
    """45A _check_stats copy-adapted: raises RuntimeError when the
    snapshot carries _rc (fatal=True, capture/setup snaps); in eval
    windows fatal=False records the failure into errors and returns
    the snap unchanged so collection continues (eval failures are
    recorded per the Phase 4.5B failure policy)."""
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


def vanilla_dump(out_path):
    return loader("dump-flows", PIN_DIR, str(out_path), timeout=120)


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
    """c2_before snapshot (copy from run_phase4b_rq2.py)."""
    try:
        with open(C2_STATS_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {"total": 0, "valid": 0, "invalid": 0, "received_seqs": []}


def c2_valid_delta(before, after):
    """c2_after - c2_before valid-beacon delta (copy from 4B)."""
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
    """Copy from run_phase4b_rq2.py: per-trial kernel/wall medians
    plus tier1_fast_pass / tier2_execs counter medians."""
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
    """First non-empty version line; per-tool argv verified in the
    Phase 4.5B brief (tcpreplay --version, hping3 --version,
    nmap --version, ab -V, slowhttptest -h first line)."""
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
    """Start an external tool in og_att (Popen, own process group so
    finish_netns_cmd can SIGTERM the whole group). cmd_list is the
    tool argv WITHOUT the `ip netns exec og_att` prefix."""
    cmd = ["ip", "netns", "exec", "og_att"] + [str(c) for c in cmd_list]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    return {"proc": proc, "cmd": cmd}


def finish_netns_cmd(handle, name, label, timeout=120):
    """Wait up to timeout seconds; on expiry SIGTERM the process
    group (SIGKILL after a grace communicate, 45A run_hping
    pattern). Returns {name,label,rc,stdout_tail,stderr_tail,
    duration_s,timeout,cmd}."""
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
    """Blocking external-tool runner: Popen
    `ip netns exec og_att <cmd>`, wait with timeout, SIGTERM the
    process group on expiry. `duration` is caller metadata recorded
    in the result (requested session seconds); the hard bound is
    `timeout`. Used for tcpreplay / slowhttptest / nmap / ab /
    hping3 capture and eval externals."""
    handle = start_netns_cmd(cmd_list)
    rec = finish_netns_cmd(handle, name, label, timeout=timeout)
    rec["requested_duration_s"] = (None if duration is None
                                    else float(duration))
    rec["stderr_tail"] = _tail(rec["stderr_tail"])
    return rec


def rotate_thread(interval_s=ROTATE_INTERVAL_S):
    """Background og-rotate-cms thread (45A Test-2 pattern): every
    interval_s seconds run og-rotate-cms, parse its JSON stdout on
    success, record errors. Returns (stop_fn, successes, errors);
    len(successes) is the rotation count (per-session deltas are
    taken by snapshotting len(successes) around a session)."""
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


def rows_to_X(rows):
    """X from feat_N capture columns (fallback feature-name columns)."""
    X = np.zeros((len(rows), 18), dtype=np.int64)
    expert = np.zeros((len(rows),), dtype=np.int64)
    for i, r in enumerate(rows):
        for j, name in enumerate(ot.FEATURE_NAMES):
            X[i, j] = _as_int(r.get("feat_%d" % j, r.get(name, 0)))
        expert[i] = _as_int(r.get("expert_id", 0))
    return X, expert


def capture_session_like4B(label, family, y, run_fn, duration,
                           heldout=False):
    """Ringbuf-consumer capture lifecycle copy-adapted from 4B
    capture_session, generalized with a run_fn() so the traffic may
    be an agent session (session_agents single spec) or an external
    netns tool (tcpreplay/slowhttptest/ab/hping3). run_fn returns
    {"agent_rc": int|None, "agent": obj|None, "stderr_tail": str,
    "external": rec|None}. Fatal: consumer rc!=0/missing CSV,
    consumer timeout, agent rc!=0, or 0 rows -- except the hping
    capture label ("hping*" prefix), where 0 rows and a
    SIGTERM-style external rc are recorded non-fatal. External-tool
    rc!=0 with rows>0 is recorded (not fatal)."""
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
    is_hping = str(label).startswith("hping")
    if agent_rc is not None and int(agent_rc) != 0:
        raise RuntimeError(
            "capture agent failed for %s (heldout=%s) rc=%s rows=%d: %s"
            % (label, heldout, agent_rc, len(rows),
               (result.get("stderr_tail") or "")[-2000:]))
    if len(rows) == 0 and not is_hping:
        raise RuntimeError(
            "capture produced 0 rows for %s (heldout=%s) agent_rc=%s "
            "external=%s" % (label, heldout, agent_rc,
                             str(result.get("external"))[:1000]))
    return {"label": label, "family": family, "y": int(y),
            "agent": result.get("agent"),
            "agent_rc": agent_rc,
            "stderr_tail": result.get("stderr_tail"),
            "external": result.get("external"),
            "hping_zero_rows_nonfatal": bool(is_hping and len(rows) == 0),
            "consumer": {"rc": int(consumer.returncode),
                         "stdout_tail": (consumer_out or "")[-2000:],
                         "stderr_tail": (consumer_err or "")[-2000:]},
            "cap_csv": str(cap_csv),
            "rows": rows, "rows_count": len(rows)}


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


def calibration_entry(trainer, calib):
    """Slim calibration dict from the trainer calibration_ keys
    (4B pattern); the full calibration_ (incl. candidate sweeps)
    is stored in receipt models.*.calibration."""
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
    """Post-calibration latched-equivalent FPR per benign subgroup:
    flow-grouped, first evaluated snapshot (smallest pkt_count >=
    min_pkts_to_eval_) per flow, trainer.predict_cascade final
    label == 1 counts flagged. Subgroups with no evaluated flows
    report evaluated=0 / fpr=0.0 (not a pass claim)."""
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


def pooled_metrics(sessions, names, fp, tn):
    """TP/FN summed over the named sessions' latched deltas;
    FP/TN supplied by the caller (Exp1 benign pool)."""
    tp = 0
    fn = 0
    for name in names:
        sess = _as_dict(sessions.get(name))
        flagged = _as_int(sess.get("latched_flagged_delta", 0))
        ev = _as_int(sess.get("latched_eval_delta", 0))
        tp += flagged
        fn += max(0, ev - flagged)
    mets = ot.precision_recall_f1_mcc(int(tp), int(fp), int(tn), int(fn))
    merged = {"tp": int(tp), "fn": int(fn), "fp": int(fp), "tn": int(tn)}
    merged.update(mets)
    return merged


def _delta_or_none(delta, key):
    d = _as_dict(delta)
    return int(_as_int(d.get(key, 0))) if key in d else None


def main():
    receipt = {
        "phase": "phase4.5b",
        "environment": {"uname": "", "python_executable": VENV_PY,
                        "disclaimer": RULE9_DISCLAIMER},
        "status": "success",
        "tools": {},
        "dataset": {},
        "models": {},
        "calibration": {},
        "calibration_subgroups": {},
        "parity": {},
        "exp1": {},
        "exp2": {},
        "exp3": {},
        "exp4": {},
    }
    state = {"attached": None}
    calibration_cfg = {"bidir": {}, "unidir": {}}
    error = None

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
        if cur == "vanilla":
            res = vanilla_detach()
            if fatal and res.returncode != 0:
                raise RuntimeError("vanilla detach failed rc=%d: %s"
                                   % (res.returncode,
                                      (res.stderr or "")[-2000:]))
            state["attached"] = None
            return {"stack": "vanilla", "rc": int(res.returncode),
                    "stderr_tail": _tail(res.stderr)}
        return {"stack": None, "rc": None}

    def attach_defense(name, admission=1, frag_policy=None):
        """Attach by defense name (4B attach_defense pattern). OG
        attaches use the calibrated tier1/tier2 models with
        threshold/sticky/min_pkts supplied both as og-attach kwargs
        and re-applied via og-set-config after attach. Admission /
        frag_policy are honored for OG only (Exp1/Exp3 admission=1,
        Exp2/Exp4 OG admission=2)."""
        detach_rec = detach_current(fatal=True)
        if name == "none":
            return {"defense": name, "detach_before": detach_rec,
                    "attached": None}
        if name in ("vanilla", "advtrain"):
            model_path = MODELS_DIR / ("%s.csv" % name)
            res = vanilla_attach(model_path)
            rec = {"defense": name, "detach_before": detach_rec,
                   "rc": int(res.returncode),
                   "stderr_tail": _tail(res.stderr),
                   "model": str(model_path)}
            try:
                rec["parsed"] = parse_json_lastline(res.stdout)
            except ValueError as exc:
                rec["parsed"] = {"_parse_error": str(exc),
                                 "_stdout_tail": _tail(res.stdout, 1000)}
            if res.returncode != 0:
                raise RuntimeError("%s attach failed rc=%d: %s"
                                   % (name, res.returncode,
                                      (res.stderr or "")[-2000:]))
            state["attached"] = "vanilla"
            return rec
        if name in ("og_bidir", "og_unidir"):
            if name == "og_unidir":
                prefix, variant, bidir = "ortho_unidir", "unidir", 0
            else:
                prefix, variant, bidir = "ortho_bidir", "bidir", 1
            cfg = _as_dict(calibration_cfg.get(variant))
            t1_path = MODELS_DIR / ("%s_tier1.csv" % prefix)
            t2_path = MODELS_DIR / ("%s_tier2.csv" % prefix)
            kwargs = {"enforce": 1, "bidir": bidir,
                      "victim_ip": VICTIM_IP,
                      "frag_policy": frag_policy, "admission": admission,
                      "min_pkts": _as_int(cfg.get("min_pkts_to_eval", 5)),
                      "ringbuf": 0, "force_t2": 0,
                      "tier1_model": str(t1_path),
                      "tier2_model": str(t2_path),
                      "tier2_threshold": _as_int(
                          cfg.get("tier2_vote_threshold", 0)),
                      "sticky_weight_x10": _as_int(
                          cfg.get("sticky_weight_x10", 20))}
            res = og_attach(**kwargs)
            rec = {"defense": name, "detach_before": detach_rec,
                   "rc": int(res.returncode),
                   "stderr_tail": _tail(res.stderr),
                   "kwargs": {k: (None if v is None else str(v))
                              for k, v in sorted(kwargs.items())}}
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
            set_kwargs = {"enforce": 1, "bidir": bidir,
                          "admission": int(admission), "force_t2": 0,
                          "ringbuf": 0, "bank": 0,
                          "sticky_weight_x10": _as_int(
                              cfg.get("sticky_weight_x10", 20)),
                          "tier2_threshold": _as_int(
                              cfg.get("tier2_vote_threshold", 0)),
                          "min_pkts": _as_int(
                              cfg.get("min_pkts_to_eval", 5)),
                          "capture_horizons": 0}
            if frag_policy is not None:
                set_kwargs["frag_policy"] = int(frag_policy)
            og_set_config(**set_kwargs)
            rec["set_config_kwargs"] = {k: str(v) for k, v in
                                        sorted(set_kwargs.items())}
            return rec
        raise ValueError("unknown defense: %s" % name)

    def eval_window(defense, label, tag, specs=None, duration=15,
                    externals=None, track_c2=False):
        """One eval window (4B eval_session pattern, generalized):
        clear by stack, stats snap (checked, recorded), optional
        external tools started first, session_agents specs, externals
        finished (SIGTERM group on timeout), c2 delta if tracked,
        stats snap, dump where attached. externals: list of
        (name, label, cmd_list, finish_timeout)."""
        attached = state["attached"]
        is_og = attached == "og"
        is_vanilla = attached == "vanilla"
        stats_errors = []
        if is_og:
            og_clear_state()
        elif is_vanilla:
            vanilla_clear()
        keys = (OG_STATS_KEYS if is_og
                else VANILLA_STATS_KEYS if is_vanilla else [])
        before = {}
        if is_og:
            before = og_stats()
        elif is_vanilla:
            before = vanilla_stats()
        if attached:
            _check_stats(before, "%s:%s:before" % (tag, label),
                         fatal=False, errors=stats_errors)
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
        after = {}
        if is_og:
            after = og_stats()
        elif is_vanilla:
            after = vanilla_stats()
        if attached:
            _check_stats(after, "%s:%s:after" % (tag, label),
                         fatal=False, errors=stats_errors)
        stats_bad = bool(attached and ("_rc" in _as_dict(before)
                                       or "_rc" in _as_dict(after)))
        delta = ({} if not attached else
                 {k: 0 for k in keys} if stats_bad else
                 stats_delta(before, after, keys))
        dump_path = WORK / ("45b_%s_%s_%s.csv" % (tag, defense, label))
        dump_rc, dump_error, counts = None, None, {"total": 0,
                                                    "verdict1": 0}
        if is_og:
            dres = og_dump("combined", dump_path)
            dump_rc = int(dres.returncode)
            if dres.returncode != 0:
                dump_error = (dres.stderr or "")[-2000:]
            else:
                counts = dump_counts(read_dump_rows(dump_path))
        elif is_vanilla:
            dres = vanilla_dump(dump_path)
            dump_rc = int(dres.returncode)
            if dres.returncode != 0:
                dump_error = (dres.stderr or "")[-2000:]
            else:
                counts = dump_counts(read_dump_rows(dump_path))
        out = {
            "defense": defense, "label": label, "tag": tag,
            "attached": attached,
            "agents": (sess or {}).get("agents", {}),
            "agent_rc": (sess or {}).get("agent_rc", {}),
            "stderr_tail": (sess or {}).get("stderr_tail", {}),
            "externals": ext_recs,
            "stats_delta": delta,
            "stats_before_rc": _as_dict(before).get("_rc"),
            "stats_after_rc": _as_dict(after).get("_rc"),
            "stats_errors": stats_errors,
            "dump_rc": dump_rc, "dump_error": dump_error,
            "dump_counts": counts,
            "dump_detection_rate": _rate(counts.get("verdict1", 0),
                                         counts.get("total", 0)),
            "latched_eval_delta": int(delta.get("unique_flows_eval", 0)),
            "latched_flagged_delta": int(
                delta.get("unique_flows_flagged", 0)),
            "stats_snapshot_failed": stats_bad,
            "detection_latched": (
                _rate(delta.get("unique_flows_flagged", 0),
                      delta.get("unique_flows_eval", 0))
                if attached and not stats_bad else None),
        }
        if track_c2:
            out["c2_valid_delta"] = int(c2_valid_delta(
                c2_before, read_c2_stats()))
        if is_og:
            denom = (delta.get("tier1_fast_pass", 0)
                     + delta.get("tier1_escalate_t2", 0))
            out["offload"] = _rate(delta.get("tier1_fast_pass", 0), denom)
            out["og_counters_delta"] = {
                k: int(delta.get(k, 0)) for k in OG_COUNTER_SUBSET}
            out["dropped_pkts_delta"] = (
                int(delta.get("tier2_drop", 0))
                + int(delta.get("tier1_fast_drop", 0))
                if ("tier2_drop" in delta or "tier1_fast_drop" in delta)
                else None)
            out["ipv4_frag_dropped_delta"] = _delta_or_none(
                delta, "ipv4_frag_dropped")
        elif is_vanilla:
            out["offload"] = None
            out["vanilla_counters_delta"] = {
                "drop_pkts": int(delta.get("drop_pkts", 0)),
                "pass_pkts": int(delta.get("pass_pkts", 0))}
            out["dropped_pkts_delta"] = _delta_or_none(delta, "drop_pkts")
            out["ipv4_frag_dropped_delta"] = _delta_or_none(
                delta, "ipv4_frag_dropped")
        else:
            out["offload"] = None
            out["dropped_pkts_delta"] = None
            out["ipv4_frag_dropped_delta"] = None
        if stats_bad:
            out["offload"] = None
            out["dropped_pkts_delta"] = None
            out["ipv4_frag_dropped_delta"] = None
        return out

    try:
        uname_res = run(["uname", "-a"], timeout=30)
        receipt["environment"]["uname"] = (uname_res.stdout or "").strip()
        receipt["environment"]["work_dir"] = str(WORK)
        receipt["environment"]["models_dir"] = str(MODELS_DIR)
        WORK.mkdir(parents=True, exist_ok=True)
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        pcap_smallflows = DATASETS / "real_benign_smallflows.pcap"
        pcap_ctu_normal = DATASETS / "real_benign_ctu_normal.pcap"
        pcap_ctu_tcp = DATASETS / "real_malware_ctu_tcp.pcap"
        for required in [LOADER, VANILLA_OBJ, TIER1_OBJ, TIER2_OBJ,
                         LAN_OBJ, SETUP_SCRIPT, TEARDOWN_SCRIPT,
                         CHAOS_SCRIPT, PARITY_SCRIPT,
                         REPO / "control_plane" / "ortho_trainer.py",
                         REPO / "control_plane" / "baselines.py",
                         pcap_smallflows, pcap_ctu_normal, pcap_ctu_tcp]:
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

        # ---- Capture attach (enforce=0, multi-horizon ringbuf) ----
        attach_res = og_attach(enforce=0, bidir=1, admission=1,
                               victim_ip="0.0.0.0",
                               min_pkts=5, ringbuf=0, force_t2=0)
        receipt["attach_capture_rc"] = int(attach_res.returncode)
        receipt["attach_capture_stderr_tail"] = _tail(attach_res.stderr)
        try:
            receipt["attach_capture"] = parse_json_lastline(attach_res.stdout)
        except ValueError as exc:
            receipt["attach_capture"] = {"_parse_error": str(exc)}
        if attach_res.returncode != 0:
            raise RuntimeError("og-attach (capture) failed rc=%d: %s"
                               % (attach_res.returncode,
                                  (attach_res.stderr or "")[-2000:]))
        state["attached"] = "og"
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

        def pcap_run(pcap_path, limit):
            return external_run(
                "tcpreplay", "pcap_replay",
                ["tcpreplay", "--intf1=veth_att", "--mbps=50",
                 "--limit=%d" % int(limit), str(pcap_path)],
                duration=40, timeout=300)

        def chaos_capture(label, family, y, profile, run_fn, duration,
                          heldout=False):
            apply_res = _require_chaos_ok(run_chaos(["apply", profile]),
                                          "apply %s" % profile)
            chaos_rec = {"profile": profile, "apply": apply_res}
            try:
                og_set_config(lan_drop_pct=25)
                chaos_rec["lan_drop_pct_set"] = 25
                sess = capture_session_like4B(label, family, y, run_fn,
                                              duration, heldout=heldout)
                return sess, chaos_rec
            finally:
                chaos_rec["clear"] = _require_chaos_ok(
                    run_chaos(["clear"]), "clear after %s" % profile)
                try:
                    og_set_config(lan_drop_pct=0)
                    chaos_rec["lan_drop_pct_restored"] = 0
                except Exception as exc:
                    chaos_rec["lan_restore_error"] = "%s: %s" % (
                        type(exc).__name__, exc)

        # ---- Train captures ----
        train_sessions = {}
        train_sessions["pcap_smallflows"] = capture_session_like4B(
            "pcap_smallflows", "benign_real", 0,
            lambda: pcap_run(pcap_smallflows, 15000), 40)
        train_sessions["pcap_ctu_normal"] = capture_session_like4B(
            "pcap_ctu_normal", "benign_real", 0,
            lambda: pcap_run(pcap_ctu_normal, 15000), 40)
        train_sessions["pcap_ctu_tcp"] = capture_session_like4B(
            "pcap_ctu_tcp", "malware_real", 1,
            lambda: pcap_run(pcap_ctu_tcp, 15000), 40)
        train_sessions["live_clean"] = capture_session_like4B(
            "live_clean", "benign_normal", 0,
            lambda: agent_run("live_clean",
                              "attack_engine/live_multi_benign.py",
                              multi_args(20, concurrency=8), 20), 20)
        train_sessions["live_flash"] = capture_session_like4B(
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
        train_sessions["slowheaders"] = capture_session_like4B(
            "slowheaders", "slow_headers", 1,
            lambda: external_run(
                "slowhttptest", "slowheaders",
                ["slowhttptest", "-H", "-c", "60", "-i", "2", "-l", "15",
                 "-u", "http://10.10.2.2:8080/"], 20, 90), 20)
        train_sessions["ab_flood"] = capture_session_like4B(
            "ab_flood", "http_flood", 1,
            lambda: external_run(
                "ab", "ab_flood",
                ["ab", "-n", "3000", "-c", "20", "-s", "2",
                 "http://10.10.2.2:8080/api/small"], 20, 180), 20)
        train_sessions["hping_syn"] = capture_session_like4B(
            "hping_syn", "hping_syn", 1,
            lambda: external_run(
                "hping3", "hping_syn",
                ["hping3", "-S", "--rand-source", "-i", "u200",
                 "-p", "8080", VICTIM_IP], 10, 15), 10)
        train_sessions["tls_base"] = capture_session_like4B(
            "tls_base", "tls_c2", 1,
            lambda: agent_run("tls_base",
                              "attack_engine/attack_tls_c2.py",
                              tls_args("baseline", 20, 4), 20), 20)

        # ---- Heldout captures (shorter) ----
        heldout_sessions = {}
        heldout_sessions["pcap_smallflows"] = capture_session_like4B(
            "pcap_smallflows", "benign_real", 0,
            lambda: pcap_run(pcap_smallflows, 5000), 25, heldout=True)
        heldout_sessions["pcap_ctu_normal"] = capture_session_like4B(
            "pcap_ctu_normal", "benign_real", 0,
            lambda: pcap_run(pcap_ctu_normal, 5000), 25, heldout=True)
        heldout_sessions["pcap_ctu_tcp"] = capture_session_like4B(
            "pcap_ctu_tcp", "malware_real", 1,
            lambda: pcap_run(pcap_ctu_tcp, 5000), 25, heldout=True)
        heldout_sessions["live_clean"] = capture_session_like4B(
            "live_clean", "benign_normal", 0,
            lambda: agent_run("live_clean",
                              "attack_engine/live_multi_benign.py",
                              multi_args(10, concurrency=4), 10),
            10, heldout=True)
        _sess, _chaos = chaos_capture(
            "chaos_gilbert10", "benign_chaos", 0, "gilbert_burst",
            lambda: agent_run("chaos_gilbert10",
                              "attack_engine/live_multi_benign.py",
                              multi_args(10, concurrency=4), 10),
            10, heldout=True)
        heldout_sessions["chaos_gilbert10"] = _sess
        heldout_sessions["chaos_gilbert10"]["chaos"] = _chaos
        heldout_sessions["slowheaders"] = capture_session_like4B(
            "slowheaders", "slow_headers", 1,
            lambda: external_run(
                "slowhttptest", "slowheaders",
                ["slowhttptest", "-H", "-c", "60", "-i", "2", "-l", "10",
                 "-u", "http://10.10.2.2:8080/"], 15, 90),
            15, heldout=True)
        heldout_sessions["ab_flood"] = capture_session_like4B(
            "ab_flood", "http_flood", 1,
            lambda: external_run(
                "ab", "ab_flood",
                ["ab", "-n", "1000", "-c", "10", "-s", "2",
                 "http://10.10.2.2:8080/api/small"], 15, 180),
            15, heldout=True)
        heldout_sessions["tls_base"] = capture_session_like4B(
            "tls_base", "tls_c2", 1,
            lambda: agent_run("tls_base",
                              "attack_engine/attack_tls_c2.py",
                              tls_args("baseline", 10, 2), 10),
            10, heldout=True)

        receipt["capture_detach"] = detach_current(fatal=True)

        train_order = list(train_sessions.keys())
        heldout_order = list(heldout_sessions.keys())

        def receipt_session(sess):
            clean = {k: v for k, v in sess.items() if k != "rows"}
            return clean

        def dataset_counts(sessions, order):
            per_label = {k: int(sessions[k]["rows_count"]) for k in order}
            per_family = {}
            benign = 0
            attack = 0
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
            "heldout": dataset_counts(heldout_sessions, heldout_order),
            "train_sessions": {k: receipt_session(train_sessions[k])
                                for k in train_order},
            "heldout_sessions": {k: receipt_session(heldout_sessions[k])
                                  for k in heldout_order},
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
                    flow_keys.append((r.get("src_ip", ""),
                                      r.get("src_port", ""),
                                      r.get("dst_ip", ""),
                                      r.get("dst_port", ""),
                                      r.get("proto", "")))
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
        (X_val, y_val, expert_val, families_val,
         val_flow_keys, heldout_rows_all) = assemble(heldout_sessions,
                                                      heldout_order)

        heldout_path = MODELS_DIR / "heldout_flows18.csv"
        heldout_header = (list(ot.FEATURE_NAMES)
                          + ["expert_id", "label", "family", "src_ip",
                             "dst_ip", "src_port", "dst_port", "proto"])
        with open(heldout_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(heldout_header)
            for label in heldout_order:
                sess = heldout_sessions[label]
                for r in sess["rows"]:
                    feat_vals = [r.get("feat_%d" % j, r.get(nm, "0"))
                                 for j, nm in enumerate(ot.FEATURE_NAMES)]
                    w.writerow(feat_vals
                               + [r.get("expert_id", "0"),
                                  int(sess["y"]), str(sess["family"]),
                                  r.get("src_ip", ""), r.get("dst_ip", ""),
                                  r.get("src_port", ""),
                                  r.get("dst_port", ""), r.get("proto", "")])

        # Downsample: slow_headers -> slowloris canonical mapping
        # for the exact-match downsample_slowloris call, mapped
        # back afterwards (4B *_base pattern).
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

        X12ds = Xds[:, :12]

        vanilla_nodes, vanilla_train_stats = baselines.train_vanilla(
            X12ds, y_ds, families=fam_ds)
        baselines.write_vanilla_csv(vanilla_nodes,
                                    str(MODELS_DIR / "vanilla.csv"))
        adv_nodes, adv_stats = baselines.train_advtrain(
            X12ds, y_ds, seed=42, families=fam_ds)
        baselines.write_vanilla_csv(adv_nodes,
                                    str(MODELS_DIR / "advtrain.csv"))

        og_bidir = ot.OrthoGuardTrainer(bidir=True)
        og_bidir.fit(Xds, y_ds, expert_ds, families=fam_ds)
        calib_b = og_bidir.calibrate(X_val, y_val, families_val,
                                     expert_val, flow_keys=val_flow_keys,
                                     alpha_fpr=ALPHA_FPR)
        og_unidir = ot.OrthoGuardTrainer(bidir=False)
        og_unidir.fit(Xds, y_ds, expert_ds, families=fam_ds)
        X_val_unidir = X_val.copy()
        X_val_unidir[:, 15] = 0
        X_val_unidir[:, 16] = 0
        X_val_unidir[:, 17] = 0
        calib_u = og_unidir.calibrate(X_val_unidir, y_val, families_val,
                                      expert_val,
                                      flow_keys=val_flow_keys,
                                      alpha_fpr=ALPHA_FPR)
        Xds_unidir = Xds.copy()
        Xds_unidir[:, 15] = 0
        Xds_unidir[:, 16] = 0
        Xds_unidir[:, 17] = 0

        # Exports AFTER calibrate (tier-1 leaf classes mutated by
        # calibrate; static/CostAware not required this phase).
        og_bidir.export_tier1_csv(str(MODELS_DIR / "ortho_bidir_tier1.csv"))
        og_bidir.export_tier2_csv(str(MODELS_DIR / "ortho_bidir_tier2.csv"))
        og_unidir.export_tier1_csv(str(MODELS_DIR / "ortho_unidir_tier1.csv"))
        og_unidir.export_tier2_csv(str(MODELS_DIR / "ortho_unidir_tier2.csv"))

        calibration_cfg = {
            "bidir": calibration_entry(og_bidir, calib_b),
            "unidir": calibration_entry(og_unidir, calib_u),
        }
        with open(MODELS_DIR / "calibration.json", "w",
                  encoding="utf-8", newline="\n") as fh:
            json.dump(calibration_cfg, fh, indent=2, sort_keys=True)
            fh.write("\n")
        receipt["calibration"] = calibration_cfg
        subgroup_names = ["benign_real", "benign_normal",
                          "benign_flash", "benign_chaos"]
        receipt["calibration_subgroups"] = {
            "alpha_fpr": float(ALPHA_FPR),
            "note": ("calibrate() constrains only exact benign_normal "
                     "and benign_3g families (Tier1 fastdrop<=0.01 "
                     "each; Tier2 combined FPR<=alpha_fpr each). "
                     "benign_real/benign_flash/benign_chaos are not "
                     "constraints; values below are post-calibration "
                     "heldout subgroup FPRs (flow-grouped first "
                     "evaluated snapshot, predict_cascade)."),
            "bidir": heldout_subgroup_fprs(
                og_bidir, X_val, y_val, families_val, expert_val,
                val_flow_keys, subgroup_names),
            "unidir": heldout_subgroup_fprs(
                og_unidir, X_val_unidir, y_val, families_val, expert_val,
                val_flow_keys, subgroup_names),
        }
        receipt["models"] = {
            "vanilla": vanilla_train_stats,
            "advtrain": adv_stats,
            "og_bidir": dict(og_bidir.stats_,
                             train_accuracy_cascade=cascade_accuracy(
                                 og_bidir, Xds, y_ds, expert_ds),
                             calibration=_as_dict(og_bidir.calibration_)
                             or _as_dict(calib_b)),
            "og_unidir": dict(og_unidir.stats_,
                              train_accuracy_cascade=cascade_accuracy(
                                  og_unidir, Xds_unidir, y_ds, expert_ds),
                              calibration=_as_dict(og_unidir.calibration_)
                              or _as_dict(calib_u)),
        }

        # ---- Parity gate (fatal) ----
        parity_cmd = [VENV_PY, str(PARITY_SCRIPT), "--mode", "all",
                      "--model-dir", str(MODELS_DIR),
                      "--heldout18", str(heldout_path),
                      "--workdir", str(WORK / "parity")]
        parity_res = run(parity_cmd, timeout=900)
        try:
            parity_obj = parse_json_lastline(parity_res.stdout)
        except ValueError:
            parity_obj = {
                "_stdout_tail": (parity_res.stdout or "")[-3000:],
                "_stderr_tail": (parity_res.stderr or "")[-3000:]}
        parity_obj["_rc"] = int(parity_res.returncode)
        receipt["parity"] = parity_obj
        PARITY_TXT.parent.mkdir(parents=True, exist_ok=True)
        with open(PARITY_TXT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("# OrthoGuard-XDP Phase 4.5B parity check\n")
            fh.write("command: %s\n" % " ".join(str(c)
                                                for c in parity_cmd))
            fh.write("date_utc: %s\n"
                     % datetime.now(timezone.utc).isoformat())
            fh.write(parity_res.stdout or "")
            if parity_res.stdout and not parity_res.stdout.endswith("\n"):
                fh.write("\n")
            if parity_res.stderr:
                fh.write("[stderr]\n")
                fh.write(parity_res.stderr)
                if not parity_res.stderr.endswith("\n"):
                    fh.write("\n")
            fh.write("rc=%d\n" % int(parity_res.returncode))
        if "_stdout_tail" in parity_obj or "_parse_error" in parity_obj:
            raise RuntimeError("parity gate stdout unparseable: %s"
                               % str(parity_obj)[:3000])
        if parity_res.returncode != 0:
            raise RuntimeError(
                "parity gate failed rc=%d: %s"
                % (parity_res.returncode,
                   ((parity_res.stdout or "")
                    + (parity_res.stderr or ""))[-3000:]))

        # ---- Exp1: 4 defenses x 5 scenarios (admission=1) ----
        def scenario_setup(defense, scenario):
            rec = {"scenario": scenario, "defense": defense}
            if scenario in CHAOS_PROFILES:
                rec["chaos_apply"] = _require_chaos_ok(
                    run_chaos(["apply", scenario]), "apply %s" % scenario)
                if state["attached"] == "og":
                    og_set_config(lan_drop_pct=25)
                    rec["lan_drop_pct"] = 25
            else:
                rec["chaos_clear"] = _require_chaos_ok(
                    run_chaos(["clear"]), "clear before %s" % scenario)
                if state["attached"] == "og":
                    og_set_config(lan_drop_pct=0)
                    rec["lan_drop_pct"] = 0
            return rec

        exp1 = {}
        for defense in ("vanilla", "advtrain", "og_unidir", "og_bidir"):
            attach_rec = attach_defense(defense, admission=1)
            entry = {"attach": attach_rec, "scenarios": {}}
            for scenario in EXP1_SCENARIOS:
                setup_rec = scenario_setup(defense, scenario)
                sess = eval_window(
                    defense, scenario, "exp1",
                    specs=[("multi",
                            "attack_engine/live_multi_benign.py",
                            multi_args(15, concurrency=8,
                                       flash=(scenario == "flash")))],
                    duration=15)
                msum = multi_summary(sess["agents"].get("multi"))
                sess["scenario_setup"] = setup_rec
                sess["multi"] = msum
                sess["fpr_latched"] = sess["detection_latched"]
                sess["completion_rate"] = msum.get("completion_rate")
                sess["p95_ms"] = msum.get("p95_ms")
                entry["scenarios"][scenario] = sess
            run_chaos(["clear"])
            if state["attached"] == "og":
                og_set_config(lan_drop_pct=0)
            exp1[defense] = entry
        receipt["exp1"] = exp1

        # ---- Benches (while og_bidir still attached) ----
        cal_b_cfg = _as_dict(calibration_cfg.get("bidir"))
        min_pkts_b = _as_int(cal_b_cfg.get("min_pkts_to_eval", 5))

        def find_seed(want_label, want_t1):
            for i in range(len(y_val)):
                if int(y_val[i]) != int(want_label):
                    continue
                if int(X_val[i, 0]) < min_pkts_b:
                    continue
                if int(ot.eval_tier1_nodes(og_bidir.tier1_nodes,
                                            X_val[i])) != int(want_t1):
                    continue
                return int(i)
            return None

        def seed_meta(idx):
            if idx is None:
                return {"seed_row_found": False, "seed_row_index": None}
            return {"seed_row_found": True, "seed_row_index": int(idx),
                    "seed_pkt_count": int(X_val[idx, 0]),
                    "seed_srv_pkts": int(X_val[idx, 15]),
                    "seed_srv_bytes": int(X_val[idx, 16]),
                    "seed_mean_pkt_len": int(X_val[idx, 2]),
                    "seed_expert_id": int(expert_val[idx]),
                    "seed_label": int(y_val[idx])}

        def write_seed_csv(idx, kind):
            path = WORK / ("bench_seed_%s.csv" % kind)
            r = heldout_rows_all[idx]
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh, lineterminator="\n")
                w.writerow(heldout_header)
                w.writerow([int(v) for v in X_val[idx]]
                           + [int(expert_val[idx]), int(y_val[idx]),
                              str(families_val[idx]), r.get("src_ip", ""),
                              r.get("dst_ip", ""), r.get("src_port", ""),
                              r.get("dst_port", ""), r.get("proto", "")])
            return path

        def og_bench_seeded(mode, kind, idx):
            meta = seed_meta(idx)
            cmd = [str(LOADER), "og-bench", str(TIER1_OBJ), str(TIER2_OBJ),
                   "--tier1-model", str(MODELS_DIR / "ortho_bidir_tier1.csv"),
                   "--tier2-model", str(MODELS_DIR / "ortho_bidir_tier2.csv"),
                   "--mode", mode, "--repeats", str(BENCH_REPEATS)]
            if idx is None:
                input_flows = str(heldout_path)
                cmd += ["--input-flows", input_flows]
            else:
                input_flows = str(write_seed_csv(idx, kind))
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
        bench_og_fast = og_bench_seeded("fast_pass", "fast", fast_idx)
        bench_og_slow = og_bench_seeded("slow_tier2", "slow", slow_idx)
        bench_vanilla = bench_trials(
            [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
             str(MODELS_DIR / "vanilla.csv"), "--repeats",
             str(BENCH_REPEATS)])
        bench_vanilla["seed_row_found"] = None
        bench_adv = bench_trials(
            [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
             str(MODELS_DIR / "advtrain.csv"), "--repeats",
             str(BENCH_REPEATS)])
        bench_adv["seed_row_found"] = None
        bench_rcs = []
        for _b in (bench_og_fast, bench_og_slow, bench_vanilla, bench_adv):
            bench_rcs.extend([int(r) for r in _b.get("rcs", [])])
        exp1["bench"] = {
            "vanilla": bench_vanilla, "advtrain": bench_adv,
            "og_fast": bench_og_fast, "og_slow": bench_og_slow,
            "seed_selection": {"fast": seed_meta(fast_idx),
                               "slow": seed_meta(slow_idx)},
            "bench_rcs": bench_rcs,
            "bench_rc_note": ("bench rc!=0 recorded, not fatal "
                              "(eval-class failure policy)"),
        }
        receipt["exp1"] = exp1

        # ---- Exp2: known / zero-day attacks (OG admission=2 + rot.) ----
        def ab_parse(stdout_text):
            comp = re.search(r"Complete requests:\s*(\d+)",
                             stdout_text or "")
            fail = re.search(r"Failed requests:\s*(\d+)",
                             stdout_text or "")
            completed = int(comp.group(1)) if comp else 0
            failed = int(fail.group(1)) if fail else 0
            return completed, failed

        def exp2_session(defense, name):
            probe_dur = 15
            if name == "known_slowheaders":
                return eval_window(
                    defense, name, "exp2",
                    specs=[probe_spec(probe_dur)], duration=probe_dur,
                    externals=[("slowhttptest", "slowheaders",
                                ["slowhttptest", "-H", "-c", "60", "-i",
                                 "2", "-l", "15", "-u",
                                 "http://10.10.2.2:8080/"], 90)])
            if name == "known_ab":
                return eval_window(
                    defense, name, "exp2", specs=None, duration=0,
                    externals=[("ab", "ab_flood",
                                ["ab", "-n", "3000", "-c", "30", "-s", "2",
                                 "http://10.10.2.2:8080/api/small"], 180)])
            if name == "zd_rudy":
                return eval_window(
                    defense, name, "exp2",
                    specs=[probe_spec(probe_dur)], duration=probe_dur,
                    externals=[("slowhttptest", "rudy",
                                ["slowhttptest", "-B", "-c", "60", "-i",
                                 "2", "-l", "15", "-s", "8192", "-u",
                                 "http://10.10.2.2:8080/upload"], 90)])
            if name == "zd_slowread":
                return eval_window(
                    defense, name, "exp2",
                    specs=[probe_spec(probe_dur)], duration=probe_dur,
                    externals=[("slowhttptest", "slowread",
                                ["slowhttptest", "-X", "-c", "30", "-i",
                                 "2", "-l", "15", "-u",
                                 "http://10.10.2.2:8080/assets/large.bin"], 90)])
            if name == "zd_nmap_t2":
                return eval_window(
                    defense, name, "exp2", specs=None, duration=0,
                    externals=[("nmap", "nmap_t2",
                                ["nmap", "-sS", "-T2", "-p", NMAP_PORTS,
                                 VICTIM_IP], 180)])
            if name == "zd_nmap_frag":
                return eval_window(
                    defense, name, "exp2", specs=None, duration=0,
                    externals=[("nmap", "nmap_frag",
                                ["nmap", "-sS", "-f", "-p", NMAP_PORTS,
                                 VICTIM_IP], 180)])
            raise ValueError("unknown exp2 session: %s" % name)

        exp2_names = ("known_slowheaders", "known_ab", "zd_rudy",
                      "zd_slowread", "zd_nmap_t2", "zd_nmap_frag")
        known_names = ("known_slowheaders", "known_ab")
        zeroday_names = ("zd_rudy", "zd_slowread", "zd_nmap_t2",
                         "zd_nmap_frag")
        exp2 = {}
        for defense in ("vanilla", "advtrain", "og_bidir"):
            is_og = defense == "og_bidir"
            if is_og:
                attach_rec = attach_defense(defense, admission=2,
                                            frag_policy=2)
            else:
                attach_rec = attach_defense(defense)
            entry = {"attach": attach_rec, "sessions": {}}
            stop_fn = None
            succ, rerrs = [], []
            try:
                if is_og:
                    stop_fn, succ, rerrs = rotate_thread(
                        ROTATE_INTERVAL_S)
                for name in exp2_names:
                    rot_before = len(succ) if is_og else None
                    sess = exp2_session(defense, name)
                    det = sess.get("detection_latched")
                    psucc = None
                    if "probe" in _as_dict(sess.get("agents")):
                        psucc = probe_success_from(
                            sess["agents"].get("probe"))
                    sess["probe_success"] = psucc
                    sess["dropped_pkts_delta"] = sess.get(
                        "dropped_pkts_delta")
                    sess["ipv4_frag_dropped_delta"] = sess.get(
                        "ipv4_frag_dropped_delta")
                    if name in ("known_slowheaders", "zd_rudy",
                                "zd_slowread"):
                        sess["asr"] = (1.0 - psucc) if psucc is not None \
                            else None
                    elif name == "known_ab":
                        ext = _as_dict(
                            _as_dict(sess.get("externals")).get("ab_flood"))
                        completed, failed = ab_parse(
                            ext.get("stdout_tail", ""))
                        sess["ab_completed"] = int(completed)
                        sess["ab_failed"] = int(failed)
                        sess["asr"] = _rate(completed, completed + failed)
                    elif name in ("zd_nmap_t2", "zd_nmap_frag"):
                        sess["asr"] = (1.0 - float(det)) \
                            if det is not None else None
                    if is_og:
                        sess["rotation"] = {
                            "successes_before": int(rot_before),
                            "successes_after": int(len(succ)),
                            "successes_delta": int(len(succ) - rot_before)}
                    entry["sessions"][name] = sess
                # Mix session (20s): benign multi (concurrency 20) +
                # probe-only + slowheaders + fragmented nmap externals.
                mix = eval_window(
                    defense, "mix", "exp2",
                    specs=[("multi",
                            "attack_engine/live_multi_benign.py",
                            multi_args(20, concurrency=20)),
                           probe_spec(20)],
                    duration=20,
                    externals=[("slowhttptest", "slowheaders",
                                ["slowhttptest", "-H", "-c", "60", "-i",
                                 "2", "-l", "20", "-u",
                                 "http://10.10.2.2:8080/"], 90),
                               ("nmap", "nmap_frag",
                                ["nmap", "-sS", "-f", "-p", NMAP_PORTS,
                                 VICTIM_IP], 180)])
                mix_multi = multi_summary(mix["agents"].get("multi"))
                mix["multi"] = mix_multi
                mix["completion_rate"] = mix_multi.get("completion_rate")
                mix["p95_ms"] = mix_multi.get("p95_ms")
                mix["probe_success"] = probe_success_from(
                    mix["agents"].get("probe"))
                mix["ipv4_frag_dropped_delta"] = mix.get(
                    "ipv4_frag_dropped_delta")
                entry["mix"] = mix
            finally:
                if stop_fn is not None:
                    entry["rotation_stop"] = stop_fn()
                elif is_og:
                    entry["rotation_stop"] = {"rotations_done": 0,
                                              "errors": [],
                                              "thread_alive": False}
            if is_og:
                entry["rotations_total"] = int(len(succ))
                entry["rotation_errors_tail"] = [
                    _tail(str(e)) for e in list(rerrs)[-20:]]
            # Pooled P/R/F1/MCC: TP/FN from Exp2 attack sessions;
            # FP/TN summed over ALL Exp1 benign scenarios (clean,
            # flash, gilbert_burst, ecmp_reorder, severe_chaos) of
            # the same defense.
            scen = _as_dict(_as_dict(exp1.get(defense)).get("scenarios"))
            fp_total = 0
            tn_total = 0
            for sc_name in EXP1_SCENARIOS:
                sc_sess = _as_dict(scen.get(sc_name))
                flagged = _as_int(sc_sess.get("latched_flagged_delta", 0))
                ev = _as_int(sc_sess.get("latched_eval_delta", 0))
                fp_total += flagged
                tn_total += max(0, ev - flagged)
            entry["pooled"] = {
                "fp_tn_source": ("sum over Exp1 scenarios %s of the "
                                 "same defense (latched flagged/eval "
                                 "deltas)" % (list(EXP1_SCENARIOS),)),
                "fp": int(fp_total), "tn": int(tn_total),
                "known": pooled_metrics(entry["sessions"], known_names,
                                        fp_total, tn_total),
                "zeroday": pooled_metrics(entry["sessions"],
                                          zeroday_names,
                                          fp_total, tn_total),
                "combined": pooled_metrics(entry["sessions"], exp2_names,
                                           fp_total, tn_total),
            }
            exp2[defense] = entry
        receipt["exp2"] = exp2
        receipt["exp2_note"] = (
            "Zero-day holdout sessions (zd_rudy slowhttptest -B, "
            "zd_slowread -X, zd_nmap_t2, zd_nmap_frag) were NEVER "
            "used in train or heldout capture; training attacks are "
            "slow_headers (-H), http_flood (ab), hping_syn and "
            "baseline tls_c2 only.")

        # ---- Exp3: live-feedback Pareto (admission=1) ----
        exp3 = {}
        for defense, budgets in (("og_bidir", BUDGETS_ALL),
                                 ("vanilla", BUDGETS_BASELINE),
                                 ("advtrain", BUDGETS_BASELINE)):
            attach_rec = attach_defense(defense, admission=1)
            exp3[defense] = {"attach": attach_rec, "budgets": {}}
            for budget in budgets:
                sess = eval_window(
                    defense, "feedback_%s" % budget, "exp3",
                    specs=[("feedback",
                            "attack_engine/live_feedback_attacker.py",
                            feedback_args(budget))],
                    duration=60, track_c2=True)
                agent = _as_dict(sess["agents"].get("feedback"))
                live = _as_dict(agent.get("live"))
                sess["budget"] = budget
                sess["theta"] = agent.get("theta")
                sess["probe"] = agent.get("probe")
                sess["live"] = agent.get("live")
                sess["asr_live"] = agent.get(
                    "asr_live", live.get("asr_live"))
                sess["effective_beacons_per_sec"] = agent.get(
                    "effective_beacons_per_sec",
                    live.get("effective_beacons_per_sec"))
                sess["bandwidth_overhead_pct"] = agent.get(
                    "bandwidth_overhead_pct", live.get("overhead_pct"))
                exp3[defense]["budgets"][budget] = sess
        exp3["_reattach_og"] = attach_defense("og_bidir", admission=1)
        receipt["exp3"] = exp3

        # ---- Exp4: combined gauntlet (20s per defense) ----
        exp4 = {}
        gauntlet_specs = [
            ("multi", "attack_engine/live_multi_benign.py",
             multi_args(20, concurrency=8, flash=True, noise=True)),
            probe_spec(20),
            ("tls_c2", "attack_engine/attack_tls_c2.py",
             tls_args("evasive", 20, 2)),
        ]
        gauntlet_externals = [
            ("slowhttptest", "slowheaders",
             ["slowhttptest", "-H", "-c", "60", "-i", "2", "-l", "20",
              "-u", "http://10.10.2.2:8080/"], 90),
            ("nmap", "nmap_frag",
             ["nmap", "-sS", "-f", "-p", NMAP_PORTS, VICTIM_IP], 180),
            ("hping3", "hping_syn",
             ["hping3", "-S", "--rand-source", "-i", "u250", "-p",
              "8080", VICTIM_IP], 35),
        ]
        for defense in ("none", "vanilla", "advtrain", "og_bidir"):
            is_og = defense == "og_bidir"
            stop_fn = None
            succ, rerrs = [], []
            if defense == "none":
                attach_rec = attach_defense("none")
            elif is_og:
                attach_rec = attach_defense(defense, admission=2,
                                            frag_policy=2)
            else:
                attach_rec = attach_defense(defense)
            chaos_apply = run_chaos(["apply", "gilbert_burst"])
            lan_rec = None
            if is_og:
                og_set_config(lan_drop_pct=25)
                lan_rec = 25
            try:
                if is_og:
                    stop_fn, succ, rerrs = rotate_thread(
                        ROTATE_INTERVAL_S)
                sess = eval_window(defense, "gauntlet", "exp4",
                                   specs=gauntlet_specs, duration=20,
                                   externals=gauntlet_externals,
                                   track_c2=True)
            finally:
                rot_rec = None
                if stop_fn is not None:
                    rot_rec = stop_fn()
                chaos_clear = run_chaos(["clear"])
                if is_og:
                    try:
                        og_set_config(lan_drop_pct=0)
                        lan_rec = 0
                    except Exception as exc:
                        lan_rec = "%s: %s" % (type(exc).__name__, exc)
            msum = multi_summary(sess["agents"].get("multi"))
            tls_agent = _as_dict(sess["agents"].get("tls_c2"))
            delta = _as_dict(sess.get("stats_delta"))
            attached_now = sess.get("attached")
            entry = {
                "attach": attach_rec,
                "chaos_apply": chaos_apply,
                "chaos_clear": chaos_clear,
                "lan_drop_pct_final": lan_rec,
                "rotation": rot_rec,
                "session": sess,
                "multi": msum,
                "completion_rate": msum.get("completion_rate"),
                "p95_ms": msum.get("p95_ms"),
                "probe_success": probe_success_from(
                    sess["agents"].get("probe")),
                "c2_valid_delta": sess.get("c2_valid_delta"),
                "tls_beacons_attempted": tls_agent.get(
                    "beacons_attempted"),
                "tls_beacons_delivered": tls_agent.get(
                    "beacons_delivered"),
                "frag_dropped_delta": (
                    _delta_or_none(delta, "ipv4_frag_dropped")
                    if attached_now else None),
                "flow_creates_d": (
                    _delta_or_none(delta, "flow_creates")
                    if attached_now else None),
                "admission_filtered_d": (
                    _delta_or_none(delta, "admission_syn_filtered")
                    if is_og else None),
                "offload": sess.get("offload") if is_og else None,
                "ringbuf_emitted_d": (
                    _delta_or_none(delta, "ringbuf_emitted")
                    if is_og else None),
                "detection_latched": sess.get("detection_latched"),
            }
            entry["detach_after"] = detach_current(fatal=False)
            exp4[defense] = entry
        receipt["exp4"] = exp4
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
            state["attached"] = state.get("attached")
            if state.get("attached") == "og":
                og_detach()
            elif state.get("attached") == "vanilla":
                vanilla_detach()
        except Exception:
            pass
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
        except Exception:
            chaos_final = None
        try:
            run(["bash", str(TEARDOWN_SCRIPT)], timeout=180)
        except Exception:
            pass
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
        print("run_phase45b_reality: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT))
    if error is not None:
        raise error
    return 0


def render_summary(r):
    L = []
    L.append("OrthoGuard-XDP Phase 4.5B reality-evaluation summary")
    L.append("phase = phase4.5b")
    L.append("status = %s" % r.get("status"))
    if r.get("error"):
        L.append("error = %s" % r.get("error"))
    L.append("")
    L.append("== Environment ==")
    env = _as_dict(r.get("environment"))
    L.append("  uname = %s" % env.get("uname", ""))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  bpffs = %s" % _fmt(r.get("bpffs")))
    L.append("  tools:")
    tools = _as_dict(r.get("tools"))
    for name in ("tcpreplay", "hping3", "nmap", "ab", "slowhttptest"):
        blk = _as_dict(tools.get(name))
        L.append("    %s path=%s version=%s"
                 % (name, _fmt(blk.get("path")), _fmt(blk.get("version"))))
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("")
    L.append("== Dataset ==")
    ds = _as_dict(r.get("dataset"))
    for part in ("train", "heldout"):
        blk = _as_dict(ds.get(part))
        if blk:
            L.append("  %s benign=%s attack=%s total=%s"
                     % (part, _fmt(blk.get("benign")),
                        _fmt(blk.get("attack")), _fmt(blk.get("total"))))
            L.append("    per_label = %s" % _fmt(blk.get("per_label")))
            L.append("    per_family = %s" % _fmt(blk.get("per_family")))
    drec = _as_dict(ds.get("downsample"))
    if drec:
        L.append("  [downsample] slowloris_before=%s cap=%s "
                 "slowloris_after=%s rows_before=%s rows_after=%s"
                 % (_fmt(drec.get("slowloris_before")),
                    _fmt(drec.get("cap")),
                    _fmt(drec.get("slowloris_after")),
                    _fmt(drec.get("train_rows_before")),
                    _fmt(drec.get("train_rows_after"))))
        L.append("    per_family_after = %s"
                 % _fmt(drec.get("per_family_after")))
        L.append("    canonical_mapping = %s"
                 % _fmt(drec.get("canonical_family_mapping")))
    L.append("")
    L.append("== Models and Calibration ==")
    models = _as_dict(r.get("models"))
    for name in ("vanilla", "advtrain", "og_bidir", "og_unidir"):
        blk = _as_dict(models.get(name))
        if not blk:
            continue
        slim = {k: v for k, v in blk.items() if k != "calibration"}
        L.append("  %s %s" % (name, _fmt(slim)))
    cal = _as_dict(r.get("calibration"))
    for variant in ("bidir", "unidir"):
        blk = _as_dict(cal.get(variant))
        if blk:
            L.append("  calibration[%s] min_pkts_to_eval=%s "
                     "tier2_vote_threshold=%s sticky_weight_x10=%s "
                     "tier1_p_ben=%s tier1_p_atk=%s feasible_tier1=%s "
                     "feasible_tier2=%s"
                     % (variant, _fmt(blk.get("min_pkts_to_eval")),
                        _fmt(blk.get("tier2_vote_threshold")),
                        _fmt(blk.get("sticky_weight_x10")),
                        _fmt(blk.get("tier1_p_ben")),
                        _fmt(blk.get("tier1_p_atk")),
                        _fmt(blk.get("feasible_tier1")),
                        _fmt(blk.get("feasible_tier2"))))
    subs = _as_dict(r.get("calibration_subgroups"))
    if subs:
        L.append("  heldout subgroup FPRs (alpha_fpr=%s):"
                 % _fmt(subs.get("alpha_fpr")))
        for variant in ("bidir", "unidir"):
            vblk = _as_dict(subs.get(variant))
            for fam in ("benign_real", "benign_normal", "benign_flash",
                        "benign_chaos"):
                ent = _as_dict(vblk.get(fam))
                L.append("    %s %s evaluated=%s flagged=%s fpr=%s"
                         % (variant, fam, _fmt(ent.get("evaluated")),
                            _fmt(ent.get("flagged")), _fmt(ent.get("fpr"))))
        L.append("  note: %s" % subs.get("note", ""))
    L.append("")
    L.append("== Parity ==")
    par = _as_dict(r.get("parity"))
    L.append("  parity rc=%s (detail: docs/receipts/"
             "phase4.5b-parity-check.txt; full JSON in receipt)"
             % _fmt(par.get("_rc")))
    L.append("")
    L.append("== Exp1 Reality Grid (FPR / Offload / Completion / p95) ==")
    exp1 = _as_dict(r.get("exp1"))
    for defense in ("vanilla", "advtrain", "og_unidir", "og_bidir"):
        entry = _as_dict(exp1.get(defense))
        scen = _as_dict(entry.get("scenarios"))
        if not scen:
            continue
        for scenario in EXP1_SCENARIOS:
            sess = _as_dict(scen.get(scenario))
            if not sess:
                continue
            L.append("  %s/%s fpr_latched=%s offload=%s "
                     "completion_rate=%s p95_ms=%s dump_detection=%s "
                     "eval=%s flagged=%s"
                     % (defense, scenario, _fmt(sess.get("fpr_latched")),
                        _fmt(sess.get("offload")),
                        _fmt(sess.get("completion_rate")),
                        _fmt(sess.get("p95_ms")),
                        _fmt(sess.get("dump_detection_rate")),
                        _fmt(sess.get("latched_eval_delta")),
                        _fmt(sess.get("latched_flagged_delta"))))
    bench = _as_dict(exp1.get("bench"))
    if bench:
        L.append("  [benches] seed_selection = %s"
                 % _fmt(bench.get("seed_selection")))
        for bname in ("vanilla", "advtrain", "og_fast", "og_slow"):
            blk = _as_dict(bench.get(bname))
            if not blk:
                continue
            L.append("    bench %s kernel_median_ns=%s wall_median_ns=%s "
                     "tier1_fast_pass_median=%s tier2_execs_median=%s rcs=%s"
                     % (bname, _fmt(blk.get("kernel_median_ns")),
                        _fmt(blk.get("wall_median_ns")),
                        _fmt(blk.get("tier1_fast_pass_median")),
                        _fmt(blk.get("tier2_execs_median")),
                        _fmt(blk.get("rcs"))))
    L.append("")
    L.append("== Exp2 Known / Zero-Day Attacks ==")
    exp2 = _as_dict(r.get("exp2"))
    for defense in ("vanilla", "advtrain", "og_bidir"):
        entry = _as_dict(exp2.get(defense))
        sess_all = _as_dict(entry.get("sessions"))
        if not sess_all:
            continue
        for name in ("known_slowheaders", "known_ab", "zd_rudy",
                     "zd_slowread", "zd_nmap_t2", "zd_nmap_frag"):
            sess = _as_dict(sess_all.get(name))
            if not sess:
                continue
            L.append("  %s/%s detection=%s asr=%s probe_success=%s "
                     "dropped_pkts=%s frag_dropped=%s eval=%s flagged=%s"
                     % (defense, name,
                        _fmt(sess.get("detection_latched")),
                        _fmt(sess.get("asr")),
                        _fmt(sess.get("probe_success")),
                        _fmt(sess.get("dropped_pkts_delta")),
                        _fmt(sess.get("ipv4_frag_dropped_delta")),
                        _fmt(sess.get("latched_eval_delta")),
                        _fmt(sess.get("latched_flagged_delta"))))
            if name == "known_ab":
                L.append("    ab completed=%s failed=%s"
                         % (_fmt(sess.get("ab_completed")),
                            _fmt(sess.get("ab_failed"))))
        if entry.get("rotations_total") is not None:
            L.append("  %s rotations_total=%s errors_tail=%s"
                     % (defense, _fmt(entry.get("rotations_total")),
                        _fmt(entry.get("rotation_errors_tail"))))
        pooled = _as_dict(entry.get("pooled"))
        if pooled:
            L.append("  %s pooled fp=%s tn=%s (source: %s)"
                     % (defense, _fmt(pooled.get("fp")),
                        _fmt(pooled.get("tn")),
                        pooled.get("fp_tn_source", "")))
            for variant in ("known", "zeroday", "combined"):
                pblk = _as_dict(pooled.get(variant))
                L.append("    pooled[%s] tp=%s fp=%s tn=%s fn=%s "
                         "precision=%s recall=%s f1=%s mcc=%s"
                         % (variant, _fmt(pblk.get("tp")),
                            _fmt(pblk.get("fp")), _fmt(pblk.get("tn")),
                            _fmt(pblk.get("fn")),
                            _fmt(pblk.get("precision")),
                            _fmt(pblk.get("recall")), _fmt(pblk.get("f1")),
                            _fmt(pblk.get("mcc"))))
        mix = _as_dict(entry.get("mix"))
        if mix:
            L.append("  %s/mix detection=%s completion_rate=%s p95_ms=%s "
                     "probe_success=%s frag_dropped=%s eval=%s flagged=%s"
                     % (defense, _fmt(mix.get("detection_latched")),
                        _fmt(mix.get("completion_rate")),
                        _fmt(mix.get("p95_ms")),
                        _fmt(mix.get("probe_success")),
                        _fmt(mix.get("ipv4_frag_dropped_delta")),
                        _fmt(mix.get("latched_eval_delta")),
                        _fmt(mix.get("latched_flagged_delta"))))
    if r.get("exp2_note"):
        L.append("  note: %s" % r.get("exp2_note"))
    L.append("")
    L.append("== Exp3 Live-Feedback Pareto ==")
    exp3 = _as_dict(r.get("exp3"))
    for defense in ("og_bidir", "vanilla", "advtrain"):
        entry = _as_dict(exp3.get(defense))
        budgets = _as_dict(entry.get("budgets"))
        for budget in BUDGETS_ALL:
            sess = _as_dict(budgets.get(budget))
            if not sess:
                continue
            L.append("  %s/%s theta=%s asr_live=%s detection=%s "
                     "effective_beacons_per_sec=%s "
                     "bandwidth_overhead_pct=%s c2_valid_delta=%s"
                     % (defense, budget,
                        json.dumps(sess.get("theta"), sort_keys=True),
                        _fmt(sess.get("asr_live")),
                        _fmt(sess.get("detection_latched")),
                        _fmt(sess.get("effective_beacons_per_sec")),
                        _fmt(sess.get("bandwidth_overhead_pct")),
                        _fmt(sess.get("c2_valid_delta"))))
    L.append("")
    L.append("== Exp4 Gauntlet (chaos gilbert_burst, 20s) ==")
    exp4 = _as_dict(r.get("exp4"))
    for defense in ("none", "vanilla", "advtrain", "og_bidir"):
        entry = _as_dict(exp4.get(defense))
        if not entry:
            continue
        L.append("  %s completion_rate=%s p95_ms=%s probe_success=%s "
                 "c2_valid_delta=%s tls_attempted=%s tls_delivered=%s "
                 "frag_dropped=%s flow_creates_d=%s admission_filtered_d=%s "
                 "offload=%s ringbuf_emitted_d=%s detection=%s"
                 % (defense, _fmt(entry.get("completion_rate")),
                    _fmt(entry.get("p95_ms")),
                    _fmt(entry.get("probe_success")),
                    _fmt(entry.get("c2_valid_delta")),
                    _fmt(entry.get("tls_beacons_attempted")),
                    _fmt(entry.get("tls_beacons_delivered")),
                    _fmt(entry.get("frag_dropped_delta")),
                    _fmt(entry.get("flow_creates_d")),
                    _fmt(entry.get("admission_filtered_d")),
                    _fmt(entry.get("offload")),
                    _fmt(entry.get("ringbuf_emitted_d")),
                    _fmt(entry.get("detection_latched"))))
    L.append("")
    L.append("== Teardown ==")
    tv = _as_dict(r.get("teardown_verification"))
    L.append("  recorded_testbed_pids = %s" % _fmt(tv.get("recorded_testbed_pids")))
    L.append("  recorded_testbed_pids_alive = %s"
             % _fmt(tv.get("recorded_testbed_pids_alive")))
    L.append("  pre_teardown_og_netns = %s"
             % _fmt(tv.get("pre_teardown_og_netns")))
    L.append("  og_netns_remaining = %s" % _fmt(tv.get("og_netns_remaining")))
    L.append("  og_netns_remaining_count = %s"
             % _fmt(tv.get("og_netns_remaining_count")))
    L.append("  bpffs_exists = %s" % _fmt(tv.get("bpffs_exists")))
    L.append("  c2_procs = %s" % _fmt(tv.get("c2_procs")))
    L.append("  host_testbed_port_listeners_count = %s"
             % _fmt(tv.get("host_testbed_port_listeners_count")))
    L.append("")
    L.append("== Definitions ==")
    L.append("  Latched: detection/FPR use unique_flows_flagged delta / "
             "unique_flows_eval delta per session (lifetime-latched "
             "flow flags), not per-packet verdicts.")
    L.append("  ASR: slow-header family (known_slowheaders, zd_rudy, "
             "zd_slowread) ASR = 1 - probe_success, probe_success = "
             "benign_traffic.py probe-only http_200 / flows_attempted. "
             "known_ab ASR = ab completed/(completed+failed) parsed "
             "from 'Complete requests'/'Failed requests' lines (0.0 "
             "on zero denominator). zd_nmap_t2 / zd_nmap_frag "
             "ASR = 1 - detection_latched (documented proxy; nmap "
             "success is not directly observable). Exp3 asr_live is "
             "the feedback attacker's own live delivered/attempted "
             "ratio. Exp4 records tls beacons_attempted/delivered "
             "and c2_valid_delta without a derived TLS ASR claim.")
    L.append("  Pooled P/R/F1/MCC (Exp2): TP = sum(unique_flows_flagged "
             "deltas) and FN = sum(eval-flagged) over the pooled "
             "attack sessions (known-only, zeroday-only, combined "
             "variants); FP/TN = sums over ALL Exp1 benign scenarios "
             "(clean, flash, gilbert_burst, ecmp_reorder, "
             "severe_chaos) of the same defense; metrics from "
             "ortho_trainer.precision_recall_f1_mcc.")
    L.append("  Offload (OG only): tier1_fast_pass delta / "
             "(tier1_fast_pass delta + tier1_escalate_t2 delta). "
             "sub_threshold_pass flows are excluded from the "
             "denominator (they were never evaluated by Tier-1). "
             "Vanilla/AdvTrain/none offload = None.")
    L.append("  Zero-day holdout (NEVER trained or held out): zd_rudy "
             "(slowhttptest -B), zd_slowread (slowhttptest -X), "
             "zd_nmap_t2, zd_nmap_frag. Training attacks are only "
             "slow_headers (slowhttptest -H), http_flood (ab), "
             "hping_syn (hping3 SYN, train capture only) and baseline "
             "tls_c2; see receipt exp2_note.")
    L.append("  Calibration: ortho_trainer.calibrate constrains ONLY "
             "the exact benign_normal and benign_3g families "
             "(Tier-1 per-family fastdrop FPR <= 0.01 each and "
             "escape <= 0.05; Tier-2 combined cascade FPR <= "
             "alpha_fpr=0.05 on each). benign_real / benign_flash / "
             "benign_chaos are generic benign_* labels: they bucket "
             "to benign_normal only for fit-time family_sample_weights, "
             "NOT for calibration constraints. Their post-calibration "
             "heldout subgroup FPRs are recorded separately above; "
             "no pooled calibration claim covers them.")
    L.append("  Horizon provenance: capture attaches with "
             "capture_horizons=1, so og-read-ringbuf feat_N rows are "
             "multi-horizon ringbuf snapshots of live flows; "
             "heldout flow_keys (src_ip,src_port,dst_ip,dst_port,"
             "proto) group snapshots per flow and calibration counts "
             "only each flow's first evaluated snapshot "
             "(smallest pkt_count >= min_pkts), matching live latched "
             "semantics. Exp1/Exp3 benches seed from heldout rows.")
    L.append("  Admission: Exp1/Exp3 OG attaches use admission=1 "
             "(CMS threshold 1 = gate off, all SYNs admitted). "
             "Exp2/Exp4 OG attaches use admission=2 (gate on) with "
             "og-rotate-cms every 2s in a background thread during "
             "OG sessions; Exp2/Exp4 OG also use frag_policy=2. "
             "Exp1/Exp3 OG frag_policy is the loader default "
             "(flag omitted).")
    L.append("  Chaos: Exp1 gilbert_burst/ecmp_reorder/severe_chaos "
             "and Exp4 gilbert_burst apply testbed/chaos_profiles.sh "
             "on veth_att; OG attaches additionally set "
             "--lan-drop-pct 25 (restored to 0 after). Train/heldout "
             "benign_chaos captures use the same pairing.")
    L.append("  Timing scope: durations are wall-clock sleeps on the "
             "WSL2 testbed; no bare-metal/native-XDP inference is made.")
    L.append("  %s" % RULE9_DISCLAIMER)
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())