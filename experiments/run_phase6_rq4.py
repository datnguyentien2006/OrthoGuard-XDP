#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 6 RQ4 orchestrator (micro-benchmarks, memory
audit, CPU isolation).

Sequence: setup_testbed -> og-attach promoted models (enforce=1,
bidir=1, admission=1, promoted_calibration thr/sticky/min_pkts,
fatal on failure) -> seeded bench suite (loader "bench" for noop /
vanilla / advtrain and loader "og-bench" fast_pass / slow_tier2 for
promoted OG, 5 trials each, bench rc recorded not fatal) ->
effective cascaded latency per regime (offload fractions read
programmatically from phase5b receipts, never hardcoded) ->
programmatic memory audit (map entries/value sizes parsed from the
.bpf.c / header sources on disk, deduped by map name across the
tier1/tier2/lan objects that share pinned maps) -> CPU isolation
bench (3 x 12s conditions idle/pinned/unpinned: concurrent
live_multi_benign + external ab load, continual-retrain CP loop on
taskset -c 12-15 vs unpinned, one og-hot-swap per CP condition
alternating promoted/wave0 banks) -> detach + teardown verify in
finally. Receipts are written in finally even on fatal error.

Bench command syntax verified against data_plane/og_loader.c
parsers (og_cmd_bench: bench <obj> [--model csv] [--repeats N],
unknown flags are a usage error, so the noop bench passes no
--model; og_cmd_og_bench: og-bench <tier1_obj> <tier2_obj>
--tier1-model/--tier2-model/--mode/--repeats/--input-flows/
--seed-pkt-count/--seed-srv-pkts/--seed-srv-bytes/--seed-pkt-len).
Seed rows are selected from models/phase5b/replay_pool.csv via
continual_learner.read_rows_csv with tier1 classes from
ortho_trainer.load_tier1_nodes(promoted_tier1.csv) (benign fast
seed tier1==0 / label 0, attack slow seed tier1==2 / label 1,
pkt_count >= promoted min_pkts); golden_pool.csv is the fallback
source for the fast seed only. Seed CSVs are written with
ortho_trainer.FEATURE_NAMES headers, the exact header family
og_parse_input_flows_csv recognises (the feat_N pool headers are
not recognised by og-bench, so the pools are never passed through
as --input-flows directly; if no seed row is found the og-bench
runs without --input-flows/seed flags and that is recorded).

Failure policy: setup, attach (incl. og-set-config re-apply) and
preflight failures are fatal (status=error, teardown in finally,
receipts still written, then the error is raised). Bench failures
are recorded per path and collection continues. Isolation external
failures (ab/live_multi/CP/hot-swap/stats) are recorded per
condition and collection continues.

Receipts: docs/receipts/phase6-rq4-eval.json and
docs/receipts/phase6-rq4-summary.txt (phase="phase6-rq4").

Helpers are copy-adapted from experiments/run_phase45b_reality.py
(loader/og_attach/og_detach/session_agents/setup-teardown helpers,
_check_stats, median_iqr, bench_trials, netns external pattern,
ab_parse core) and experiments/run_phase5_rq3.py (run_continual_cli
direct-script form + taskset prefix, hot_swap helper); this module
imports neither.
"""

import ast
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
from pathlib import Path

import numpy as np

try:
    import resource
except ImportError:  # pragma: no cover - non-Linux dev hosts
    resource = None

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "control_plane"))
import continual_learner as cl  # noqa: E402
import ortho_trainer as ot  # noqa: E402

VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_phase6rq4")
MODELS_OG = REPO / "models" / "phase5b"
MODELS_VAN = REPO / "models" / "phase45b"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
NOOP_OBJ = LOADER_DIR / "xdp_pass_noop.bpf.o"
VANILLA_OBJ = LOADER_DIR / "vanilla_xdp.bpf.o"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
CHAOS_SCRIPT = REPO / "testbed" / "chaos_profiles.sh"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase6-rq4-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase6-rq4-summary.txt"
RQ3_EVAL_JSON = REPO / "docs" / "receipts" / "phase5b-rq3-eval.json"
PCAP_JSON = REPO / "docs" / "receipts" / "phase5b-pcap-track.json"
VERIFIER_TXT = REPO / "docs" / "receipts" / "phase4.5a-verifier-check.txt"
PROM_TIER1 = MODELS_OG / "promoted_tier1.csv"
PROM_TIER2 = MODELS_OG / "promoted_tier2.csv"
PROM_CAL = MODELS_OG / "promoted_calibration.json"
WAVE0_TIER1 = MODELS_OG / "wave0_tier1.csv"
WAVE0_TIER2 = MODELS_OG / "wave0_tier2.csv"
WAVE0_CAL = MODELS_OG / "calibration.json"
REPLAY_CSV = MODELS_OG / "replay_pool.csv"
GOLDEN_CSV = MODELS_OG / "golden_pool.csv"
VANILLA_CSV_PATH = MODELS_VAN / "vanilla.csv"
ADVTRAIN_CSV_PATH = MODELS_VAN / "advtrain.csv"

VICTIM_IP = "10.10.2.2"
SEED = "42"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

BENCH_REPEATS = 100000
BENCH_TRIALS = 5
CONDITION_S = 12
CP_TASKSET = ["taskset", "-c", "12-15"]
CP_ITER_TIMEOUT_S = 180
CP_MAX_ITERS = 200
AB_CMD = ["ab", "-n", "20000", "-c", "20", "-s", "2",
          "http://10.10.2.2:8080/api/small"]
AB_FINISH_TIMEOUT_S = 180

# Copy-adapted from run_phase45b_reality.py OG_STATS_KEYS.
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
NETNS_CMDS = ("attach", "detach", "og-attach", "og-detach")

RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with SKB/generic XDP attached in og_mid; no "
    "line-rate or native-XDP claim is made from these results."
)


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
    """og-attach copy-adapted from run_phase45b_reality.py."""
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
    """45B _check_stats: raises when fatal=True; fatal=False records
    into errors and returns the snap unchanged."""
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


def run_chaos(args, timeout=60):
    cap = run_capture(["bash", str(CHAOS_SCRIPT)]
                      + [str(a) for a in args], timeout=timeout)
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"]),
            "stderr_tail": _tail(cap["stderr"])}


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


def _tool_version(name):
    """First non-empty version line (45B pattern)."""
    path = shutil.which(name)
    if not path:
        return {"path": None, "version": None}
    attempts = {"ab": [["-V"]]}.get(name, [["--version"]])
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
    group (SIGKILL after a grace communicate)."""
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
    """Copy from run_phase45b_reality.py: per-trial kernel/wall
    medians plus tier1_fast_pass / tier2_execs counter medians."""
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


def safe_bench(cmd):
    """bench_trials with recorded (not raised) failure: a bench
    timeout/launch error yields None medians and an error string so
    the remaining bench paths still run (bench rc recorded policy)."""
    try:
        result = bench_trials(cmd)
    except Exception as exc:
        result = {"trials": [], "rcs": [],
                  "kernel_median_ns": None, "kernel_iqr_ns": None,
                  "kernel_trials_ns": [], "wall_median_ns": None,
                  "wall_iqr_ns": None, "wall_trials_ns": [],
                  "tier1_fast_pass_trials": [],
                  "tier1_fast_pass_median": None,
                  "tier2_execs_trials": [],
                  "tier2_execs_median": None,
                  "error": "%s: %s" % (type(exc).__name__, exc)}
    result["cmd"] = [str(c) for c in cmd]
    return result


def hot_swap(shadow_bank, tier1_csv, tier2_csv, thr, sticky, salt,
             pace_us=50):
    """og-hot-swap host-direct (copy from run_phase5_rq3.py). Flags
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


def cpu_count():
    """Runtime CPU count for PERCPU map sizing: sched affinity when
    available, else os.cpu_count(), else the spec-reference 16."""
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return int(os.cpu_count() or 16)


def load_json_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh), None
    except Exception as exc:
        return {}, "%s: %s" % (type(exc).__name__, exc)


def load_bidir_calibration(path):
    """{"bidir": {...}} calibration files -> slim thr/sticky/min_pkts."""
    data, err = load_json_file(path)
    cfg = _as_dict(_as_dict(data).get("bidir")) or _as_dict(data)
    return {"tier2_vote_threshold": _as_int(
                cfg.get("tier2_vote_threshold", 0)),
            "sticky_weight_x10": _as_int(
                cfg.get("sticky_weight_x10", 20), 20),
            "min_pkts_to_eval": _as_int(
                cfg.get("min_pkts_to_eval", 4), 4),
            "raw": cfg, "load_error": err}


def _dig(obj, *keys):
    """(found, value) walk of nested dicts; found=False when any
    key along the path is missing (recorded-error fallback)."""
    cur = obj
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return (False, None)
        cur = cur[k]
    return (True, cur)


def count_csv_data_rows(path):
    """Data rows in a model CSV (lines - 1 header, blanks ignored)."""
    count = 0
    with open(path, encoding="utf-8") as fh:
        lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    if lines:
        count = len(lines) - 1
    return int(count)


# ------------------------------------------------------------------
# Memory audit (programmatic computation from on-disk sources)
# ------------------------------------------------------------------

def scrape_defines(paths):
    """Simple integer #defines (OG_FLOW_TABLE_MAX etc.)."""
    consts = {}
    pat = re.compile(r"^\s*#define\s+([A-Za-z_]\w*)\s+(\d+)\s*$", re.M)
    for p in paths:
        try:
            text = Path(p).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for name, val in pat.findall(text):
            consts[name] = int(val)
    return consts


def scrape_struct_sizes(paths):
    """sizeof(struct X) == N _Static_asserts (multiline tolerant)."""
    sizes = {}
    pat = re.compile(
        r"_Static_assert\(\s*sizeof\(struct\s+([A-Za-z_]\w*)\)\s*==\s*(\d+)")
    for p in paths:
        try:
            text = Path(p).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for name, val in pat.findall(text):
            sizes[name] = int(val)
    sizes.update({"__u32": 4, "__u64": 8, "__u16": 2, "__u8": 1})
    return sizes


def _eval_entries_expr(expr, consts):
    """Evaluate a max_entries arithmetic expression over scraped
    #defines via an AST walk (no eval of header text)."""
    tree = ast.parse(str(expr).strip(), mode="eval")

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, int):
                return int(node.value)
            raise ValueError("non-integer constant in %r" % expr)
        if isinstance(node, ast.Name):
            if node.id in consts:
                return int(consts[node.id])
            raise ValueError("unknown constant %s in %r" % (node.id, expr))
        if isinstance(node, ast.BinOp):
            a = ev(node.left)
            b = ev(node.right)
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            if isinstance(node.op, ast.Div):
                return a // b if b else 0
            if isinstance(node.op, ast.FloorDiv):
                return a // b if b else 0
            if isinstance(node.op, ast.Mod):
                return a % b if b else 0
            raise ValueError("unsupported operator in %r" % expr)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -ev(node.operand)
        raise ValueError("unsupported expression %r" % expr)

    return int(ev(tree))


_MAP_RE = re.compile(
    r"struct\s*\{(?P<body>[^{}]*)\}\s*(?P<name>[A-Za-z_]\w*)\s+"
    r"SEC\(\"\.maps\"\)", re.S)
_MAP_TYPE_RE = re.compile(r"__uint\(\s*type\s*,\s*([A-Za-z_]\w*)\s*\)")
_MAP_ENTRIES_RE = re.compile(r"__uint\(\s*max_entries\s*,\s*([^)]+)\)")
_MAP_VALUE_RE = re.compile(r"__type\(\s*value\s*,\s*([^)]+)\)")


def parse_maps_from_file(path, consts, struct_sizes, ncpu):
    """One {name, entries, value_bytes, total_bytes, ...} per map
    definition in a .bpf.c file. total = entries * value_size
    (x ncpu for PERCPU maps); RINGBUF max_entries is a byte size,
    so its total is the capacity itself and value_bytes is None."""
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    out = []
    for m in _MAP_RE.finditer(text):
        body = m.group("body")
        name = m.group("name")
        tm = _MAP_TYPE_RE.search(body)
        em = _MAP_ENTRIES_RE.search(body)
        vm = _MAP_VALUE_RE.search(body)
        mtype = tm.group(1) if tm else None
        expr = em.group(1).strip() if em else None
        value_type = None
        value_bytes = None
        if vm:
            raw = vm.group(1).strip()
            value_type = raw[len("struct "):].strip() if raw.startswith("struct ") else raw
            value_bytes = struct_sizes.get(value_type)
        entries = None
        expr_error = None
        if expr is not None:
            try:
                entries = _eval_entries_expr(expr, consts)
            except Exception as exc:
                expr_error = "%s: %s" % (type(exc).__name__, exc)
        percpu = bool(mtype and "PERCPU" in mtype)
        is_ringbuf = bool(mtype and mtype == "BPF_MAP_TYPE_RINGBUF")
        total = None
        note = None
        if entries is not None:
            if is_ringbuf:
                total = int(entries)
                note = ("ringbuf capacity bytes: max_entries is the "
                        "byte size, not an entry count")
            elif value_bytes is not None:
                total = int(entries) * int(value_bytes)
                if percpu:
                    total = total * int(ncpu)
                    note = "PERCPU: entries*value_bytes*%d cpus" % int(ncpu)
            else:
                note = "value size unknown for %r" % value_type
        rec = {"name": name, "file": str(path), "type": mtype,
               "max_entries_expr": expr, "entries": entries,
               "value_type": value_type, "value_bytes": value_bytes,
               "percpu": percpu, "total_bytes": total, "note": note}
        if expr_error:
            rec["entries_error"] = expr_error
        out.append(rec)
    return out


def parse_verifier_receipt():
    """Fallback verifier counts from phase4.5a-verifier-check.txt:
    the og-attach JSON line (tier1/tier2/lan_rx) plus the vanilla
    attach text line (verifier_processed_insns=...)."""
    fallback = {"tier1": None, "tier2": None, "lan_rx": None,
                "vanilla": None, "error": None}
    try:
        text = VERIFIER_TXT.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        fallback["error"] = "%s: %s" % (type(exc).__name__, exc)
        return fallback
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and "tier1" in obj:
            for key in ("tier1", "tier2", "lan_rx"):
                if isinstance(obj.get(key), dict):
                    fallback[key] = obj[key]
            break
    vm = re.search(r"verifier_processed_insns=(\d+)", text)
    if vm:
        van = {"verifier_processed_insns": int(vm.group(1))}
        for key in ("nr_prog_insns", "jited_prog_len", "xlated_prog_len"):
            km = re.search(r"%s=(\d+)" % key, text)
            if km:
                van[key] = int(km.group(1))
        fallback["vanilla"] = van
    return fallback


def audit_memory(ncpu, attach_parsed):
    """Programmatic map-footprint audit. OG maps are deduped by
    name (tier1 definitions first): tier2/lan_rx redefine the same
    shared maps, which og_loader reuses as the same pinned fds, so
    counting every file would double-count."""
    consts = scrape_defines([LOADER_DIR / "og_common.h",
                             LOADER_DIR / "common_defs.h"])
    struct_sizes = scrape_struct_sizes(
        [LOADER_DIR / "og_common.h", LOADER_DIR / "common_defs.h",
         LOADER_DIR / "vanilla_xdp.bpf.c"])
    errors = []
    og_seen = {}
    og_skipped = []
    for fname in ("orthoguard_tier1.bpf.c", "orthoguard_tier2.bpf.c",
                  "orthoguard_lan_rx.bpf.c"):
        try:
            maps = parse_maps_from_file(LOADER_DIR / fname, consts,
                                        struct_sizes, ncpu)
        except Exception as exc:
            errors.append("%s: %s: %s" % (fname, type(exc).__name__, exc))
            continue
        for rec in maps:
            if rec["name"] in og_seen:
                og_skipped.append({"name": rec["name"],
                                   "file": str(LOADER_DIR / fname),
                                   "reason": ("duplicate definition of a "
                                              "shared map already counted "
                                              "from %s"
                                              % og_seen[rec["name"]]["file"])})
            else:
                og_seen[rec["name"]] = rec
    og_maps = list(og_seen.values())
    try:
        vanilla_maps = parse_maps_from_file(
            LOADER_DIR / "vanilla_xdp.bpf.c", consts, struct_sizes, ncpu)
    except Exception as exc:
        vanilla_maps = []
        errors.append("vanilla_xdp.bpf.c: %s: %s"
                      % (type(exc).__name__, exc))

    def _total(maps):
        vals = [m["total_bytes"] for m in maps
                if m.get("total_bytes") is not None]
        return int(sum(vals))

    def _unpriced(maps):
        return [m["name"] for m in maps if m.get("total_bytes") is None]

    og_total = _total(og_maps)
    vanilla_total = _total(vanilla_maps)
    dt_node_bytes = struct_sizes.get("dt_node")
    tree_capacity = consts.get("OG_MAX_TREE_NODES")
    advtrain_note = {
        "note": ("advtrain runs the same vanilla_xdp program and map "
                 "footprint as vanilla (identical maps/program); only "
                 "the tree_nodes model rows differ. Node-row counts "
                 "below are counted programmatically from the CSVs "
                 "(data lines, header excluded) and priced at the "
                 "scraped struct dt_node size from common_defs.h."),
        "dt_node_bytes": dt_node_bytes,
        "tree_capacity_nodes": tree_capacity,
        "tree_capacity_bytes": (int(tree_capacity) * int(dt_node_bytes)
                                if tree_capacity is not None
                                and dt_node_bytes is not None else None),
    }
    for label, path in (("vanilla", VANILLA_CSV_PATH),
                        ("advtrain", ADVTRAIN_CSV_PATH)):
        try:
            nodes = count_csv_data_rows(path)
            advtrain_note[label] = {
                "model_csv": str(path), "nodes": int(nodes),
                "used_bytes": (int(nodes) * int(dt_node_bytes)
                               if dt_node_bytes is not None else None)}
        except Exception as exc:
            advtrain_note[label] = {"model_csv": str(path),
                                    "error": "%s: %s"
                                             % (type(exc).__name__, exc)}

    fallback = parse_verifier_receipt()
    live = {}
    for key in ("tier1", "tier2", "lan_rx"):
        v = _as_dict(attach_parsed).get(key)
        live[key] = v if isinstance(v, dict) else None
    if any(live.values()):
        verifier = {
            "og_source": ("live og-attach parsed JSON (isolation "
                          "attach, this run)"),
            "tier1": live["tier1"], "tier2": live["tier2"],
            "lan_rx": live["lan_rx"],
            "vanilla": fallback.get("vanilla"),
            "vanilla_source": ("docs/receipts/"
                               "phase4.5a-verifier-check.txt"),
            "receipt_fallback": fallback}
    else:
        verifier = {
            "og_source": ("docs/receipts/"
                          "phase4.5a-verifier-check.txt (fallback)"),
            "tier1": fallback.get("tier1"),
            "tier2": fallback.get("tier2"),
            "lan_rx": fallback.get("lan_rx"),
            "vanilla": fallback.get("vanilla"),
            "vanilla_source": ("docs/receipts/"
                               "phase4.5a-verifier-check.txt"),
            "receipt_fallback": fallback}
    return {
        "method": ("entries * value_bytes scraped from _Static_assert "
                   "sizeof checks; PERCPU maps additionally x ncpu "
                   "(runtime cpu_count); ringbuf total is its byte "
                   "capacity. Keys and kernel bookkeeping excluded."),
        "percpu_cpus_used": int(ncpu),
        "defines_scraped": {k: consts[k] for k in sorted(consts)
                            if k in ("OG_FLOW_TABLE_MAX", "OG_SUSPECT_MAX",
                                     "OG_LAN_REPLY_MAX", "OG_CMS_ROWS",
                                     "OG_CMS_BUCKETS", "OG_TIER1_MAX_NODES",
                                     "OG_TIER2_MAX_NODES_PER_EXPERT",
                                     "OG_NUM_EXPERTS", "OG_MAX_TREE_NODES",
                                     "VANILLA_LRU_MAX_ENTRIES")},
        "struct_sizes_scraped": {k: struct_sizes[k] for k in sorted(
            struct_sizes)},
        "og_maps": og_maps,
        "og_duplicates_skipped": og_skipped,
        "og_total_bytes": og_total,
        "og_total_kb": og_total / 1024.0,
        "og_unpriced_maps": _unpriced(og_maps),
        "vanilla_maps": vanilla_maps,
        "vanilla_total_bytes": vanilla_total,
        "vanilla_total_kb": vanilla_total / 1024.0,
        "vanilla_unpriced_maps": _unpriced(vanilla_maps),
        "advtrain": advtrain_note,
        "verifier_counts": verifier,
        "errors": errors,
    }


# ------------------------------------------------------------------
# Bench suite
# ------------------------------------------------------------------

def find_seed(pool, tier1_nodes, min_pkts, want_label, want_t1):
    """First row (pool order) with label/pkt gates and the wanted
    in-memory tier1 class (45B find_seedlogic over pool arrays)."""
    X = np.asarray(pool.get("X"))
    y = np.asarray(pool.get("y")).reshape(-1)
    if X.ndim != 2 or len(y) == 0:
        return None
    for i in range(len(y)):
        if int(y[i]) != int(want_label):
            continue
        if int(X[i, 0]) < int(min_pkts):
            continue
        if int(ot.eval_tier1_nodes(tier1_nodes, X[i])) != int(want_t1):
            continue
        return int(i)
    return None


def seed_meta(pool, idx, source_label):
    if idx is None:
        return {"seed_row_found": False, "seed_row_index": None,
                "seed_source": source_label}
    X = np.asarray(pool.get("X"))
    y = np.asarray(pool.get("y")).reshape(-1)
    experts = np.asarray(pool.get("expert_ids")).reshape(-1)
    fams = list(pool.get("families") or [])
    return {"seed_row_found": True, "seed_row_index": int(idx),
            "seed_source": source_label,
            "seed_pkt_count": int(X[idx, 0]),
            "seed_srv_pkts": int(X[idx, 15]),
            "seed_srv_bytes": int(X[idx, 16]),
            "seed_mean_pkt_len": int(X[idx, 2]),
            "seed_expert_id": int(experts[idx]),
            "seed_label": int(y[idx]),
            "seed_family": str(fams[idx]) if idx < len(fams) else ""}


def write_seed_csv(pool, idx, kind):
    """Single-row seed CSV with ot.FEATURE_NAMES headers (the
    header family og_parse_input_flows_csv recognises)."""
    path = WORK / ("bench_seed_%s.csv" % kind)
    X = np.asarray(pool.get("X"))
    y = np.asarray(pool.get("y")).reshape(-1)
    experts = np.asarray(pool.get("expert_ids")).reshape(-1)
    fams = list(pool.get("families") or [])
    keys = list(pool.get("flow_keys") or [])
    fk = keys[idx] if idx < len(keys) else ("", 0, "", 0, 0)
    header = (list(ot.FEATURE_NAMES)
              + ["expert_id", "label", "family", "src_ip", "dst_ip",
                 "src_port", "dst_port", "proto"])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerow([int(v) for v in X[idx]]
                   + [int(experts[idx]), int(y[idx]),
                      str(fams[idx]) if idx < len(fams) else "",
                      str(fk[0]), str(fk[2]), str(fk[1]), str(fk[3]),
                      str(fk[4])])
    return path


def empty_bench(cmd, error):
    return {"trials": [], "rcs": [], "kernel_median_ns": None,
            "kernel_iqr_ns": None, "kernel_trials_ns": [],
            "wall_median_ns": None, "wall_iqr_ns": None,
            "wall_trials_ns": [], "tier1_fast_pass_trials": [],
            "tier1_fast_pass_median": None, "tier2_execs_trials": [],
            "tier2_execs_median": None, "cmd": [str(c) for c in cmd],
            "error": error}


def run_bench_suite(min_pkts):
    """noop/vanilla/advtrain via loader bench; og_fast/og_slow via
    seeded og-bench (45B og_bench_seeded pattern). Bench rc and
    launch failures are recorded, never fatal."""
    bench = {}
    bench["noop"] = safe_bench(
        [str(LOADER), "bench", str(NOOP_OBJ), "--repeats",
         str(BENCH_REPEATS)])
    bench["vanilla"] = safe_bench(
        [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
         str(VANILLA_CSV_PATH), "--repeats", str(BENCH_REPEATS)])
    bench["advtrain"] = safe_bench(
        [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
         str(ADVTRAIN_CSV_PATH), "--repeats", str(BENCH_REPEATS)])
    seed_selection = {}
    fast_meta = {"seed_row_found": False, "seed_row_index": None}
    slow_meta = {"seed_row_found": False, "seed_row_index": None}
    try:
        tier1_nodes = ot.load_tier1_nodes(str(PROM_TIER1))
        replay_pool = cl.read_rows_csv(str(REPLAY_CSV))
        fast_pool, fast_source = replay_pool, "replay_pool"
        fast_idx = find_seed(replay_pool, tier1_nodes, min_pkts, 0, 0)
        if fast_idx is None:
            golden_pool = cl.read_rows_csv(str(GOLDEN_CSV))
            g_idx = find_seed(golden_pool, tier1_nodes, min_pkts, 0, 0)
            if g_idx is not None:
                fast_pool, fast_source, fast_idx = (
                    golden_pool, "golden_pool_fallback", g_idx)
        slow_idx = find_seed(replay_pool, tier1_nodes, min_pkts, 1, 2)
        fast_meta = seed_meta(fast_pool, fast_idx, fast_source)
        slow_meta = seed_meta(replay_pool, slow_idx, "replay_pool")

        def og_bench_seeded(mode, kind, pool, idx, meta):
            cmd = [str(LOADER), "og-bench", str(TIER1_OBJ),
                   str(TIER2_OBJ), "--tier1-model", str(PROM_TIER1),
                   "--tier2-model", str(PROM_TIER2), "--mode", mode,
                   "--repeats", str(BENCH_REPEATS)]
            if idx is None:
                # No seed row: run unseeded (loader default profile)
                # and record why; the feat_N pool header is not a
                # valid --input-flows header (see module docstring).
                meta = dict(meta)
                meta["input_flows_note"] = (
                    "no seed row found; og-bench run without "
                    "--input-flows/seed flags (loader default profile)")
                result = safe_bench(cmd)
            else:
                input_flows = str(write_seed_csv(pool, idx, kind))
                cmd += ["--input-flows", input_flows,
                        "--seed-pkt-count", str(meta["seed_pkt_count"]),
                        "--seed-srv-pkts", str(meta["seed_srv_pkts"]),
                        "--seed-srv-bytes", str(meta["seed_srv_bytes"]),
                        "--seed-pkt-len", str(meta["seed_mean_pkt_len"])]
                result = safe_bench(cmd)
                result["input_flows"] = input_flows
            result.update(meta)
            result["bench_mode"] = mode
            return result

        bench["og_fast"] = og_bench_seeded("fast_pass", "fast",
                                           fast_pool, fast_idx, fast_meta)
        bench["og_slow"] = og_bench_seeded("slow_tier2", "slow",
                                           replay_pool, slow_idx, slow_meta)
        # Recorded checks (not fatal on mismatch).
        fmed = bench["og_fast"].get("tier2_execs_median")
        bench["og_fast"]["check_tier2_execs_equals_zero"] = (
            None if fmed is None else bool(fmed == 0))
        smed = bench["og_slow"].get("tier2_execs_median")
        bench["og_slow"]["check_tier2_execs_equals_repeats"] = (
            None if smed is None
            else bool(smed == BENCH_REPEATS))
    except Exception as exc:
        err = "%s: %s" % (type(exc).__name__, exc)
        for name, mode in (("og_fast", "fast_pass"),
                           ("og_slow", "slow_tier2")):
            if name not in bench:
                bench[name] = empty_bench(
                    [str(LOADER), "og-bench", str(TIER1_OBJ),
                     str(TIER2_OBJ), "--tier1-model", str(PROM_TIER1),
                     "--tier2-model", str(PROM_TIER2), "--mode", mode,
                     "--repeats", str(BENCH_REPEATS)], err)
                bench[name]["bench_mode"] = mode
        bench["og_fast"].setdefault("check_tier2_execs_equals_zero", None)
        bench["og_slow"].setdefault(
            "check_tier2_execs_equals_repeats", None)
        seed_selection["error"] = err
    seed_selection["fast"] = fast_meta
    seed_selection["slow"] = slow_meta
    bench["seed_selection"] = seed_selection
    bench_rcs = []
    for name in ("noop", "vanilla", "advtrain", "og_fast", "og_slow"):
        bench_rcs.extend([int(r) for r in _as_dict(
            bench.get(name)).get("rcs", [])])
    bench["bench_rcs"] = bench_rcs
    bench["bench_rc_note"] = ("bench rc!=0 / launch failure recorded, "
                              "not fatal (eval-class failure policy)")
    return bench


def compute_effective_latency(bench):
    """L_eff = offload*L_fast + (1-offload)*L_slow per regime, with
    offloads read from the phase5b receipts (never hardcoded).
    Missing keys or missing kernel medians yield a recorded error
    and L_eff_ns=None for that regime."""
    out = {
        "formula": ("L_eff_ns = offload * L_fast_ns + "
                    "(1 - offload) * L_slow_ns"),
        "L_fast_ns": _as_dict(bench.get("og_fast")).get(
            "kernel_median_ns"),
        "L_slow_ns": _as_dict(bench.get("og_slow")).get(
            "kernel_median_ns"),
        "baseline_kernel_median_ns": {
            name: _as_dict(bench.get(name)).get("kernel_median_ns")
            for name in ("noop", "vanilla", "advtrain")},
        "regimes": {},
    }
    fast_ns = out["L_fast_ns"]
    slow_ns = out["L_slow_ns"]
    specs = [
        ("live_clean", RQ3_EVAL_JSON,
         "wave0.eval.clean.offload", ("wave0", "eval", "clean",
                                     "offload")),
        ("live_chaos", RQ3_EVAL_JSON,
         "wave0.eval.chaos_gilbert.offload", ("wave0", "eval",
                                              "chaos_gilbert",
                                              "offload")),
        ("real_pcap", PCAP_JSON,
         "metrics.og_unidir.offload.offload",
         ("metrics", "og_unidir", "offload", "offload")),
    ]
    loaded = {}
    for regime, src_path, src_key, dig_keys in specs:
        entry = {"offload_source": "docs/receipts/%s: %s"
                 % (src_path.name, src_key),
                 "offload": None, "L_eff_ns": None,
                 "L_fast_ns": fast_ns, "L_slow_ns": slow_ns}
        if src_path not in loaded:
            loaded[src_path] = load_json_file(src_path)
        data, load_err = loaded[src_path]
        if load_err:
            entry["error"] = "cannot load %s: %s" % (src_path, load_err)
        else:
            found, value = _dig(data, *dig_keys)
            if not found:
                # pcap fallback shape: metrics.og_unidir.offload is a
                # dict whose float value sits under its own "offload".
                found2, alt = _dig(data, *(dig_keys[:-1]))
                if isinstance(alt, (int, float)):
                    found, value = True, alt
            if not found:
                entry["error"] = ("missing key %s in %s"
                                  % (src_key, src_path.name))
            else:
                entry["offload"] = _as_float(value, None)
                if fast_ns is None or slow_ns is None:
                    entry["error"] = ("kernel median missing "
                                      "(og_fast=%s og_slow=%s)"
                                      % (fast_ns, slow_ns))
                elif entry["offload"] is None:
                    entry["error"] = "offload is not numeric: %r" % (value,)
                else:
                    entry["L_eff_ns"] = (
                        float(entry["offload"]) * float(fast_ns)
                        + (1.0 - float(entry["offload"])) * float(slow_ns))
        out["regimes"][regime] = entry
    return out


# ------------------------------------------------------------------
# CPU isolation bench
# ------------------------------------------------------------------

def ab_parse(stdout_text):
    """ab summary lines: Complete/Failed requests, Requests per
    second (45B ab_parse core extended with the rate line)."""
    text = stdout_text or ""
    comp = re.search(r"Complete requests:\s*(\d+)", text)
    fail = re.search(r"Failed requests:\s*(\d+)", text)
    rate = re.search(r"Requests per second:\s*([\d.]+)", text)
    return {
        "completed": int(comp.group(1)) if comp else 0,
        "failed": int(fail.group(1)) if fail else 0,
        "requests_per_sec": float(rate.group(1)) if rate else None,
    }


def _rusage_maxrss_kb():
    if resource is None:
        return None
    try:
        return int(resource.getrusage(
            resource.RUSAGE_CHILDREN).ru_maxrss)
    except Exception:
        return None


def cp_once(cond, pinned, out_dir, affinity_holder):
    """One continual-retrain iteration (direct-script form, RQ3
    run_continual_cli pattern): taskset -c 12-15 prefix iff pinned.
    Wrapped in /usr/bin/time -v when available (shutil.which)
    for peak RSS; otherwise RUSAGE_CHILDREN ru_maxrss delta
    (documented approximate). The subprocess pid affinity is
    captured best-effort via taskset -pc while it runs."""
    base = (list(CP_TASKSET) if pinned else []) + [
        VENV_PY, str(REPO / "control_plane" / "continual_learner.py"),
        "retrain",
        "--pool-csv", str(REPLAY_CSV),
        "--golden-csv", str(GOLDEN_CSV),
        "--replay-csv", str(REPLAY_CSV),
        "--mode", "guarded",
        "--out-dir", str(out_dir),
        "--init-tier1", str(PROM_TIER1),
        "--init-tier2", str(PROM_TIER2),
        "--init-calibration", str(PROM_CAL),
    ]
    time_path = shutil.which("/usr/bin/time") or shutil.which("time")
    cmd = ([time_path, "-v"] + base) if time_path else list(base)
    rss_before = _rusage_maxrss_kb()
    rec = {"cond": cond, "pinned": bool(pinned),
           "cmd": [str(c) for c in cmd], "time_v_path": time_path,
           "rc": None, "timeout": False, "wall_ms": None,
           "peak_rss_mb": None, "peak_rss_method": None,
           "affinity_text": None, "report": {},
           "stdout_tail": "", "stderr_tail": ""}
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            cwd=str(REPO))
    if affinity_holder.get("text") is None:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and proc.poll() is None:
            cap = run_capture(["taskset", "-pc", str(proc.pid)],
                              timeout=10)
            txt = ((cap["stdout"] or "") + (cap["stderr"] or "")).strip()
            if cap["rc"] == 0 and txt:
                affinity_holder["text"] = txt
                break
            time.sleep(0.05)
    timed_out = False
    try:
        out, err = proc.communicate(timeout=float(CP_ITER_TIMEOUT_S))
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        try:
            proc.kill()
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=10)
        except Exception:
            out = _timeout_text(exc.stdout)
            err = _timeout_text(exc.stderr)
    wall_ms = float(time.monotonic() - t0) * 1000.0
    rec["wall_ms"] = wall_ms
    rec["rc"] = proc.returncode
    rec["timeout"] = bool(timed_out)
    rec["affinity_text"] = affinity_holder.get("text")
    rec["stdout_tail"] = _tail(out)
    rec["stderr_tail"] = _tail(err)
    try:
        rec["report"] = parse_json_lastline(out)
    except ValueError as exc:
        rec["report"] = {"_parse_error": str(exc)}
    if time_path:
        m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)",
                      err or "")
        if m:
            rec["peak_rss_mb"] = int(m.group(1)) / 1024.0
            rec["peak_rss_method"] = "gnu_time_v_maxrss_kb_to_mb"
    if rec["peak_rss_mb"] is None:
        rss_after = _rusage_maxrss_kb()
        if rss_before is not None and rss_after is not None:
            rec["peak_rss_mb"] = max(0, rss_after - rss_before) / 1024.0
            rec["peak_rss_method"] = (
                "resource.getrusage(RUSAGE_CHILDREN) ru_maxrss "
                "delta kb->mb (cumulative-max semantics, approx)")
    return rec


def cp_loop(cond, pinned, stop_event, holder):
    """Back-to-back retrain iterations until stop_event is set
    (load window end). A launch exception is recorded once and
    stops the loop (avoids a fast-fail spin); the iteration cap
    bounds a pathologically fast loop."""
    out_dir = WORK / ("cp_out_%s" % cond)
    affinity_holder = {"text": None}
    iterations = []
    try:
        while not stop_event.is_set() and len(iterations) < CP_MAX_ITERS:
            try:
                iterations.append(cp_once(cond, pinned, out_dir,
                                          affinity_holder))
            except Exception as exc:
                holder["error"] = "%s: %s" % (type(exc).__name__, exc)
                break
    finally:
        holder["iterations"] = iterations
        holder["affinity_text"] = affinity_holder.get("text")
        holder["iterations_capped"] = (
            len(iterations) >= CP_MAX_ITERS
            and not stop_event.is_set())


def reset_condition(label):
    """og-clear-state + chaos clear between isolation conditions.
    Recorded, not fatal (isolation external-failure policy)."""
    rec = {"label": label, "clear_state": None,
           "clear_state_error": None, "chaos_clear": None}
    try:
        rec["clear_state"] = og_clear_state()
    except Exception as exc:
        rec["clear_state_error"] = "%s: %s" % (type(exc).__name__, exc)
    rec["chaos_clear"] = run_chaos(["clear"])
    return rec


def run_isolation_condition(cond, pinned, prom_cfg, wave0_cfg,
                            bank_state):
    """One 12s isolation condition. pinned: True=taskset CP,
    False=unpinned CP, None=idle (no CP loop, no hot-swap)."""
    errors = []
    reset_rec = reset_condition(cond)
    stats_errors = []
    before = _check_stats(og_stats(), "isolation:%s:before" % cond,
                          fatal=False, errors=stats_errors)
    cp_enabled = pinned is not None
    stop_event = threading.Event()
    holder = {"iterations": [], "affinity_text": None, "error": None,
              "iterations_capped": False}
    thread = None
    ab_handle = None
    ab_rec = None
    sess = None
    swap_rec = None
    try:
        ab_handle = start_netns_cmd(AB_CMD)
        if cp_enabled:
            thread = threading.Thread(
                target=cp_loop,
                args=(cond, bool(pinned), stop_event, holder),
                daemon=True)
            thread.start()
        sess = session_agents(
            [("multi", "attack_engine/live_multi_benign.py",
              multi_args(CONDITION_S, concurrency=8))], CONDITION_S)
    finally:
        stop_event.set()
        if thread is not None:
            thread.join(timeout=float(CP_ITER_TIMEOUT_S) + 30.0)
        if cp_enabled and sess is not None:
            # One hot-swap inside each CP condition, alternating
            # banks: bank0(promoted) -> shadow1 wave0 files, then
            # bank1 -> shadow0 promoted files.
            try:
                if bank_state.get("bank", 0) == 0:
                    shadow, mk = 1, "wave0"
                    t1, t2 = WAVE0_TIER1, WAVE0_TIER2
                    thr = _as_int(wave0_cfg.get(
                        "tier2_vote_threshold", 0))
                    sticky = _as_int(wave0_cfg.get(
                        "sticky_weight_x10", 20), 20)
                else:
                    shadow, mk = 0, "promoted"
                    t1, t2 = PROM_TIER1, PROM_TIER2
                    thr = _as_int(prom_cfg.get(
                        "tier2_vote_threshold", 0))
                    sticky = _as_int(prom_cfg.get(
                        "sticky_weight_x10", 20), 20)
                salt = 41000 if cond == "pinned" else 42000
                swap_rec = hot_swap(shadow, t1, t2, thr, sticky, salt,
                                    pace_us=50)
                swap_rec["model_kind"] = mk
                swap_rec["shadow_bank_requested"] = int(shadow)
                new_bank = _as_dict(swap_rec.get("parsed")).get(
                    "new_bank")
                if swap_rec.get("rc") == 0 and new_bank is not None:
                    bank_state["bank"] = _as_int(new_bank)
            except Exception as exc:
                errors.append("hot_swap: %s: %s"
                              % (type(exc).__name__, exc))
        if ab_handle is not None:
            try:
                ab_rec = finish_netns_cmd(ab_handle, "ab", cond,
                                          timeout=AB_FINISH_TIMEOUT_S)
            except Exception as exc:
                errors.append("ab finish: %s: %s"
                              % (type(exc).__name__, exc))
    after = _check_stats(og_stats(), "isolation:%s:after" % cond,
                         fatal=False, errors=stats_errors)
    stats_bad = ("_rc" in _as_dict(before)
                 or "_rc" in _as_dict(after))
    delta = ({} if stats_bad
             else stats_delta(before, after, OG_STATS_KEYS))
    dropped = None
    if not stats_bad and delta:
        dropped = (int(delta.get("tier1_fast_drop", 0))
                   + int(delta.get("tier2_drop", 0)))
    ab_parsed = ab_parse((ab_rec or {}).get("stdout_tail", ""))
    cp_summary = None
    if cp_enabled:
        iters = list(holder.get("iterations") or [])
        walls = [float(r["wall_ms"]) for r in iters
                 if r.get("wall_ms") is not None]
        rsss = [float(r["peak_rss_mb"]) for r in iters
                if r.get("peak_rss_mb") is not None]
        cp_summary = {
            "iterations": iters,
            "iters": len(iters),
            "wall_ms_total": float(sum(walls)) if walls else None,
            "wall_ms_per_iter": walls,
            "peak_rss_mb_max": max(rsss) if rsss else None,
            "peak_rss_method": (iters[0].get("peak_rss_method")
                                if iters else None),
            "affinity_text": holder.get("affinity_text"),
            "thread_alive": bool(thread.is_alive()) if thread else False,
            "iterations_capped": bool(holder.get(
                "iterations_capped", False)),
            "error": holder.get("error"),
        }
    return {
        "condition": cond, "pinned": pinned,
        "duration_s": CONDITION_S,
        "reset": reset_rec,
        "stats_errors": stats_errors,
        "stats_before_rc": _as_dict(before).get("_rc"),
        "stats_after_rc": _as_dict(after).get("_rc"),
        "stats_snapshot_failed": bool(stats_bad),
        "stats_delta": delta,
        "dropped_delta": dropped,
        "dropped_definition": ("tier1_fast_drop delta + tier2_drop "
                               "delta (og-stats before/after)"),
        "agents": (sess or {}).get("agents", {}),
        "agent_rc": (sess or {}).get("agent_rc", {}),
        "stderr_tail": (sess or {}).get("stderr_tail", {}),
        "live_multi": multi_summary(
            (sess or {}).get("agents", {}).get("multi")),
        "ab": {"cmd": [str(c) for c in AB_CMD],
               "record": ab_rec, "parsed": ab_parsed},
        "cp": cp_summary,
        "hot_swap": swap_rec,
        "active_bank_after": bank_state.get("bank", 0),
        "errors": errors,
    }


# ------------------------------------------------------------------
# main
# ------------------------------------------------------------------

def main():
    ncpu = cpu_count()
    receipt = {
        "phase": "phase6-rq4",
        "environment": {"uname": "", "kernel": "",
                        "python_executable": VENV_PY,
                        "nproc": int(ncpu),
                        "work_dir": str(WORK),
                        "models_og_dir": str(MODELS_OG),
                        "models_vanilla_dir": str(MODELS_VAN),
                        "disclaimer": RULE9_DISCLAIMER},
        "status": "success",
        "tools": {},
        "bench": {},
        "effective_latency": {},
        "memory": {},
        "isolation": {},
    }
    state = {"attached": None}
    error = None
    bank_state = {"bank": 0}

    try:
        uname_res = run(["uname", "-a"], timeout=30)
        receipt["environment"]["uname"] = (uname_res.stdout or "").strip()
        urel_res = run(["uname", "-r"], timeout=30)
        receipt["environment"]["kernel"] = (urel_res.stdout or "").strip()
        WORK.mkdir(parents=True, exist_ok=True)
        for required in [LOADER, NOOP_OBJ, VANILLA_OBJ, TIER1_OBJ,
                         TIER2_OBJ, LAN_OBJ, SETUP_SCRIPT,
                         TEARDOWN_SCRIPT, CHAOS_SCRIPT, PROM_TIER1,
                         PROM_TIER2, PROM_CAL, WAVE0_TIER1, WAVE0_TIER2,
                         WAVE0_CAL, REPLAY_CSV, GOLDEN_CSV,
                         VANILLA_CSV_PATH, ADVTRAIN_CSV_PATH,
                         RQ3_EVAL_JSON, PCAP_JSON, VERIFIER_TXT,
                         LOADER_DIR / "og_common.h",
                         LOADER_DIR / "common_defs.h",
                         LOADER_DIR / "orthoguard_tier1.bpf.c",
                         LOADER_DIR / "orthoguard_tier2.bpf.c",
                         LOADER_DIR / "orthoguard_lan_rx.bpf.c",
                         LOADER_DIR / "vanilla_xdp.bpf.c",
                         REPO / "control_plane" / "continual_learner.py",
                         REPO / "control_plane" / "ortho_trainer.py"]:
            if not Path(required).exists():
                raise RuntimeError("preflight missing file: %s" % required)
        receipt["tools"] = {"ab": _tool_version("ab")}
        receipt["environment"]["gnu_time"] = {
            "path": (shutil.which("/usr/bin/time")
                     or shutil.which("time"))}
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

        prom_cfg = load_bidir_calibration(PROM_CAL)
        wave0_cfg = load_bidir_calibration(WAVE0_CAL)
        receipt["isolation"]["promoted_calibration"] = {
            k: prom_cfg[k] for k in ("tier2_vote_threshold",
                                     "sticky_weight_x10",
                                     "min_pkts_to_eval")}
        receipt["isolation"]["wave0_calibration"] = {
            k: wave0_cfg[k] for k in ("tier2_vote_threshold",
                                      "sticky_weight_x10",
                                      "min_pkts_to_eval")}
        receipt["isolation"]["calibration_load_errors"] = {
            "promoted": prom_cfg.get("load_error"),
            "wave0": wave0_cfg.get("load_error")}
        receipt["isolation"]["condition_duration_s"] = CONDITION_S

        # ---- Attach promoted OG (fatal) ----
        kwargs = {"enforce": 1, "bidir": 1, "victim_ip": VICTIM_IP,
                  "admission": 1,
                  "min_pkts": _as_int(prom_cfg.get(
                      "min_pkts_to_eval", 4), 4),
                  "ringbuf": 0, "force_t2": 0,
                  "tier1_model": str(PROM_TIER1),
                  "tier2_model": str(PROM_TIER2),
                  "tier2_threshold": _as_int(prom_cfg.get(
                      "tier2_vote_threshold", 0)),
                  "sticky_weight_x10": _as_int(prom_cfg.get(
                      "sticky_weight_x10", 20), 20)}
        res = og_attach(**kwargs)
        attach_rec = {"rc": int(res.returncode),
                      "stderr_tail": _tail(res.stderr),
                      "kwargs": {k: str(v) for k, v in
                                 sorted(kwargs.items())}}
        try:
            attach_rec["parsed"] = parse_json_lastline(res.stdout)
        except ValueError as exc:
            attach_rec["parsed"] = {"_parse_error": str(exc),
                                    "_stdout_tail": _tail(res.stdout, 1000)}
        receipt["isolation"]["attach"] = attach_rec
        if res.returncode != 0:
            raise RuntimeError("og-attach (promoted) failed rc=%d: %s"
                               % (res.returncode,
                                  (res.stderr or "")[-2000:]))
        state["attached"] = "og"
        og_set_config(enforce=1, bidir=1, admission=1, force_t2=0,
                      ringbuf=0, bank=0,
                      sticky_weight_x10=kwargs["sticky_weight_x10"],
                      tier2_threshold=kwargs["tier2_threshold"],
                      min_pkts=kwargs["min_pkts"],
                      capture_horizons=0)

        # ---- Section 1: bench suite (recorded) ----
        bench = run_bench_suite(kwargs["min_pkts"])
        receipt["bench"] = bench
        receipt["effective_latency"] = compute_effective_latency(bench)

        # ---- Section 2: memory audit (programmatic, recorded) ----
        attach_parsed = _as_dict(attach_rec.get("parsed"))
        try:
            receipt["memory"] = audit_memory(ncpu, attach_parsed)
        except Exception as exc:
            receipt["memory"] = {
                "error": "%s: %s" % (type(exc).__name__, exc),
                "percpu_cpus_used": int(ncpu)}

        # ---- Section 3: CPU isolation (recorded per condition) ----
        conditions = {}
        for cond, pinned in (("idle", None), ("pinned", True),
                             ("unpinned", False)):
            try:
                conditions[cond] = run_isolation_condition(
                    cond, pinned, prom_cfg, wave0_cfg, bank_state)
            except Exception as exc:
                conditions[cond] = {
                    "condition": cond, "pinned": pinned,
                    "error": "%s: %s" % (type(exc).__name__, exc)}
        receipt["isolation"]["conditions"] = conditions
        receipt["isolation"]["final_active_bank"] = bank_state.get(
            "bank", 0)
    except Exception as exc:
        error = exc
        receipt["status"] = "error"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            if state.get("attached") == "og":
                detach_res = og_detach()
                receipt["teardown_detach"] = {
                    "rc": int(detach_res.returncode),
                    "stderr_tail": _tail(detach_res.stderr)}
                state["attached"] = None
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
            c2_lines = [ln for ln in (pg.stdout or "").splitlines()
                        if ln.strip()]
        except Exception:
            c2_lines = []
        try:
            ss_res = run(["ss", "-ltn"], timeout=30)
            listeners = [ln for ln in (ss_res.stdout or "").splitlines()
                         if (":8080" in ln or ":8443" in ln
                             or ":9443" in ln)]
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
        print("run_phase6_rq4: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT))
    if error is not None:
        raise error
    return 0


def render_summary(r):
    L = []
    L.append("OrthoGuard-XDP Phase 6 RQ4 summary")
    L.append("phase = phase6-rq4")
    L.append("status = %s" % r.get("status"))
    if r.get("error"):
        L.append("error = %s" % r.get("error"))
    L.append("")
    L.append("== Environment ==")
    env = _as_dict(r.get("environment"))
    L.append("  uname = %s" % env.get("uname", ""))
    L.append("  kernel = %s" % env.get("kernel", ""))
    L.append("  nproc = %s" % _fmt(env.get("nproc")))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  bpffs = %s" % _fmt(r.get("bpffs")))
    ab_tool = _as_dict(_as_dict(r.get("tools")).get("ab"))
    L.append("  ab path=%s version=%s"
             % (_fmt(ab_tool.get("path")), _fmt(ab_tool.get("version"))))
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("")
    L.append("== Bench suite (5 paths x 5 trials, repeats=%d) =="
             % BENCH_REPEATS)
    bench = _as_dict(r.get("bench"))
    L.append("  seed_selection = %s" % _fmt(bench.get("seed_selection")))
    for name in ("noop", "vanilla", "advtrain", "og_fast", "og_slow"):
        blk = _as_dict(bench.get(name))
        if not blk:
            continue
        extra = ""
        if blk.get("check_tier2_execs_equals_zero") is not None:
            extra += (" check_tier2_execs==0=%s"
                      % _fmt(blk.get("check_tier2_execs_equals_zero")))
        if blk.get("check_tier2_execs_equals_repeats") is not None:
            extra += (" check_tier2_execs==repeats=%s"
                      % _fmt(blk.get(
                          "check_tier2_execs_equals_repeats")))
        if blk.get("error"):
            extra += " error=%s" % blk.get("error")
        L.append("  %s kernel_median_ns=%s kernel_iqr_ns=%s "
                 "wall_median_ns=%s wall_iqr_ns=%s "
                 "tier1_fast_pass_median=%s tier2_execs_median=%s "
                 "rcs=%s%s"
                 % (name, _fmt(blk.get("kernel_median_ns")),
                    _fmt(blk.get("kernel_iqr_ns")),
                    _fmt(blk.get("wall_median_ns")),
                    _fmt(blk.get("wall_iqr_ns")),
                    _fmt(blk.get("tier1_fast_pass_median")),
                    _fmt(blk.get("tier2_execs_median")),
                    _fmt(blk.get("rcs")), extra))
    L.append("")
    L.append("== Effective cascaded latency ==")
    eff = _as_dict(r.get("effective_latency"))
    L.append("  formula: %s" % eff.get("formula", ""))
    L.append("  L_fast_ns=%s L_slow_ns=%s vanilla_ns=%s advtrain_ns=%s "
             "noop_ns=%s"
             % (_fmt(eff.get("L_fast_ns")), _fmt(eff.get("L_slow_ns")),
                _fmt(_as_dict(eff.get(
                    "baseline_kernel_median_ns")).get("vanilla")),
                _fmt(_as_dict(eff.get(
                    "baseline_kernel_median_ns")).get("advtrain")),
                _fmt(_as_dict(eff.get(
                    "baseline_kernel_median_ns")).get("noop"))))
    for regime in ("live_clean", "live_chaos", "real_pcap"):
        blk = _as_dict(_as_dict(eff.get("regimes")).get(regime))
        if not blk:
            continue
        L.append("  %s offload=%s L_eff_ns=%s source=%s%s"
                 % (regime, _fmt(blk.get("offload")),
                    _fmt(blk.get("L_eff_ns")),
                    blk.get("offload_source", ""),
                    (" error=%s" % blk.get("error"))
                    if blk.get("error") else ""))
    L.append("")
    L.append("== Memory audit ==")
    mem = _as_dict(r.get("memory"))
    if mem.get("error"):
        L.append("  error = %s" % mem.get("error"))
    L.append("  og_total_kb = %s (bytes=%s, percpu_cpus=%s)"
             % (_fmt(mem.get("og_total_kb")),
                _fmt(mem.get("og_total_bytes")),
                _fmt(mem.get("percpu_cpus_used"))))
    L.append("  vanilla_total_kb = %s (bytes=%s)"
             % (_fmt(mem.get("vanilla_total_kb")),
                _fmt(mem.get("vanilla_total_bytes"))))
    L.append("  og_maps:")
    for m in mem.get("og_maps") or []:
        L.append("    %s entries=%s value_bytes=%s total_bytes=%s%s"
                 % (m.get("name"), _fmt(m.get("entries")),
                    _fmt(m.get("value_bytes")),
                    _fmt(m.get("total_bytes")),
                    (" note=%s" % m.get("note")) if m.get("note") else ""))
    L.append("  vanilla_maps:")
    for m in mem.get("vanilla_maps") or []:
        L.append("    %s entries=%s value_bytes=%s total_bytes=%s%s"
                 % (m.get("name"), _fmt(m.get("entries")),
                    _fmt(m.get("value_bytes")),
                    _fmt(m.get("total_bytes")),
                    (" note=%s" % m.get("note")) if m.get("note") else ""))
    adv = _as_dict(mem.get("advtrain"))
    if adv:
        L.append("  advtrain note: %s" % adv.get("note", ""))
        L.append("    dt_node_bytes=%s tree_capacity_nodes=%s "
                 "tree_capacity_bytes=%s vanilla=%s advtrain=%s"
                 % (_fmt(adv.get("dt_node_bytes")),
                    _fmt(adv.get("tree_capacity_nodes")),
                    _fmt(adv.get("tree_capacity_bytes")),
                    _fmt(adv.get("vanilla")), _fmt(adv.get("advtrain"))))
    vc = _as_dict(mem.get("verifier_counts"))
    if vc:
        L.append("  verifier_counts source(og)=%s vanilla_source=%s"
                 % (vc.get("og_source", ""), vc.get("vanilla_source", "")))
        for key in ("tier1", "tier2", "lan_rx", "vanilla"):
            L.append("    %s = %s" % (key, _fmt(vc.get(key))))
    if mem.get("errors"):
        L.append("  errors = %s" % _fmt(mem.get("errors")))
    L.append("")
    L.append("== CPU isolation (12s conditions) ==")
    iso = _as_dict(r.get("isolation"))
    L.append("  promoted_calibration = %s"
             % _fmt(iso.get("promoted_calibration")))
    conds = _as_dict(iso.get("conditions"))
    for cond in ("idle", "pinned", "unpinned"):
        blk = _as_dict(conds.get(cond))
        if not blk:
            continue
        if blk.get("error"):
            L.append("  %s error=%s" % (cond, blk.get("error")))
            continue
        ab = _as_dict(_as_dict(blk.get("ab")).get("parsed"))
        lm = _as_dict(blk.get("live_multi"))
        cp = _as_dict(blk.get("cp"))
        sw = _as_dict(blk.get("hot_swap"))
        L.append("  %s ab_req_per_sec=%s ab_completed=%s ab_failed=%s "
                 "live_completion=%s live_p95_ms=%s "
                 "cp_wall_ms_total=%s cp_iters=%s cp_peak_rss_mb=%s "
                 "dropped_delta=%s"
                 % (cond, _fmt(ab.get("requests_per_sec")),
                    _fmt(ab.get("completed")), _fmt(ab.get("failed")),
                    _fmt(lm.get("completion_rate")),
                    _fmt(lm.get("p95_ms")),
                    _fmt(cp.get("wall_ms_total")),
                    _fmt(cp.get("iters")),
                    _fmt(cp.get("peak_rss_mb_max")),
                    _fmt(blk.get("dropped_delta"))))
        L.append("    affinity=%s peak_rss_method=%s hot_swap_rc=%s "
                 "hot_swap_new_bank=%s active_bank_after=%s errors=%s"
                 % (_fmt(cp.get("affinity_text")),
                    _fmt(cp.get("peak_rss_method")),
                    _fmt(sw.get("rc")),
                    _fmt(_as_dict(sw.get("parsed")).get("new_bank")),
                    _fmt(blk.get("active_bank_after")),
                    _fmt(blk.get("errors"))))
    L.append("")
    L.append("== Teardown ==")
    tv = _as_dict(r.get("teardown_verification"))
    L.append("  recorded_testbed_pids = %s"
             % _fmt(tv.get("recorded_testbed_pids")))
    L.append("  recorded_testbed_pids_alive = %s"
             % _fmt(tv.get("recorded_testbed_pids_alive")))
    L.append("  pre_teardown_og_netns = %s"
             % _fmt(tv.get("pre_teardown_og_netns")))
    L.append("  og_netns_remaining = %s"
             % _fmt(tv.get("og_netns_remaining")))
    L.append("  og_netns_remaining_count = %s"
             % _fmt(tv.get("og_netns_remaining_count")))
    L.append("  bpffs_exists = %s" % _fmt(tv.get("bpffs_exists")))
    L.append("  c2_procs = %s" % _fmt(tv.get("c2_procs")))
    L.append("  host_testbed_port_listeners_count = %s"
             % _fmt(tv.get("host_testbed_port_listeners_count")))
    L.append("")
    L.append("== Definitions ==")
    L.append("  Bench method: og_loader bench/og-bench run the "
             "program standalone under bpf_prog_test_run "
             "(opts.repeat=%d) on host; kernel_duration_ns_per_pkt "
             "is the kernel-reported per-packet duration and wall "
             "is the loader CLOCK_MONOTONIC per-packet mean. "
             "Medians/IQR over 5 trials per path." % BENCH_REPEATS)
    L.append("  OG seed method: fast seed = first replay_pool row "
             "(golden_pool fallback) with label 0, pkt_count >= "
             "promoted min_pkts and in-memory tier1 class 0 "
             "(ot.eval_tier1_nodes on promoted_tier1); slow seed = "
             "first replay_pool row with label 1 and tier1 class 2. "
             "og_fast tier2_execs median==0 and og_slow median=="
             "repeats are recorded checks, not fatal.")
    L.append("  Effective latency: L_eff = offload*L_fast + "
             "(1-offload)*L_slow using bench kernel medians; "
             "offloads are read from the cited phase5b receipts "
             "at runtime (no hardcoded fractions). Missing keys "
             "record an error and L_eff=None for that regime.")
    L.append("  Map byte computation: total_bytes = entries "
             "(max_entries expr evaluated over #defines scraped "
             "from og_common.h/common_defs.h) * value_bytes "
             "(sizeof scraped from _Static_asserts). PERCPU maps "
             "are multiplied by the runtime cpu count (nproc=%s "
             "in this run; spec reference x16). RINGBUF total is "
             "its byte capacity (max_entries is a byte size). "
             "Key sizes and kernel bookkeeping are excluded. OG "
             "maps are deduped by name across tier1/tier2/lan_rx "
             "(shared pinned maps counted once)."
             % _fmt(env.get("nproc")))
    L.append("  Verifier counts: live og-attach parsed JSON from "
             "this run preferred for tier1/tier2/lan_rx; the "
             "phase4.5a receipt values are the recorded fallback "
             "(vanilla verifier counts always come from that "
             "receipt; no vanilla attach is performed here).")
    L.append("  CPU isolation method: OG promoted attach "
             "(enforce=1 bidir=1 admission=1) stays up for all "
             "conditions. Each 12s condition runs live_multi_benign "
             "(concurrency 8, in og_att) and external ab "
             "(netns og_att) concurrently. pinned adds a "
             "continual-retrain CP loop under taskset -c 12-15, "
             "unpinned runs the same loop without taskset, idle "
             "runs neither CP nor hot-swap. One og-hot-swap "
             "(--pace-us 50, alternating banks "
             "promoted<->wave0) runs inside each CP condition "
             "after the load agents finish and before ab is "
             "joined. CP peak RSS is from /usr/bin/time -v when "
             "present (shutil.which checked at runtime), else "
             "RUSAGE_CHILDREN ru_maxrss delta (approximate). CP "
             "affinity text is taskset -pc on the CP subprocess "
             "pid, captured best-effort while it runs. Dropped "
             "delta = tier1_fast_drop + tier2_drop og-stats "
             "deltas per condition; og-clear-state + chaos clear "
             "reset between conditions.")
    L.append("  Timing scope: durations are wall-clock sleeps on "
             "the WSL2 testbed; no bare-metal/native-XDP "
             "inference is made.")
    L.append("  %s" % RULE9_DISCLAIMER)
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())