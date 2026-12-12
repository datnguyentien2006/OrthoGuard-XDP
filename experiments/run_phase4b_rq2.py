#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 4B RQ2 live evaluation orchestrator.

Sequence: multi-horizon live capture (enforce=0, bidir=1,
capture_horizons=1, min_pkts=5) via og-read-ringbuf feat_N rows ->
slowloris downsampling -> train Vanilla / AdvTrain / OG-Bidir /
OG-Unidir / CostAware-Static with family-weighted fits ->
flow-grouped FPR-constrained calibration on heldout
(calibrate(..., flow_keys=..., alpha_fpr=0.025)) -> calibration-aware
parity gate -> Exp4B-1 cascaded vs tier2-always-on clean trade-off +
seeded/trained benches -> Exp4B-2 EoT Pareto (OG-Bidir all budgets;
Vanilla/AdvTrain at B0/B2/B4, attacker white-box vs OG-Bidir by
design) -> Exp4B-3 compound concurrent attack -> Exp4B-4 six-defense
ablation. Teardown always runs in finally; receipts:
docs/receipts/phase4b-rq2-eval.json +
phase4b-rq2-summary.txt.

Detection/FPR use LATCHED lifetime counters (unique_flows_eval /
unique_flows_flagged deltas per session). ASR definitions and the F1
pools are documented in the summary Definitions section.

Failure policy: setup, attach/og-attach, train, parity, bench-load
and capture (incl. the ringbuf consumer) failures are fatal.
Eval/EoT session agent anomalies are recorded (dump_error /
stderr_tail / parse-error agent dicts) and collection continues.
"""

import csv
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "control_plane"))
import baselines  # noqa: E402
import ortho_trainer as ot  # noqa: E402

VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_phase4b")
MODELS_DIR = REPO / "models" / "phase4b"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
VANILLA_OBJ = LOADER_DIR / "vanilla_xdp.bpf.o"
NOOP_OBJ = LOADER_DIR / "xdp_pass_noop.bpf.o"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase4b-rq2-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase4b-rq2-summary.txt"
C2_STATS_PATH = "/tmp/og_testbed/c2_stats.json"
PARITY_SCRIPT = REPO / "control_plane" / "test_phase3_trainer.py"
EOT_SCRIPT = REPO / "attack_engine" / "eot_adaptive_attacker.py"

VICTIM_IP = "10.10.2.2"
SRC_NORMAL = "10.10.1.2"
SRC_3G = "10.10.1.3"
SEED = "42"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

DUR_TRAIN_BENIGN = 20
DUR_TRAIN_SLOW = 20
DUR_TRAIN_FLOOD = 15
DUR_TRAIN_C2 = 20
DUR_HELDOUT = 10
DUR_CLEAN_EVAL = 15
DUR_ATTACK_EVAL = 15
DUR_FLOOD_EVAL = 12
DUR_EOT = 15
BENCH_REPEATS = 100000
BENCH_TRIALS = 5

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
]
VANILLA_STATS_KEYS = [
    "rx_pkts", "pass_pkts", "drop_pkts", "flow_creates", "flow_evals",
    "bypass_pkts", "unique_flows_eval", "unique_flows_flagged",
    "flow_flag_latched",
]
OG_COUNTER_SUBSET = [
    "tier1_fast_pass", "tier1_escalate_t2", "tier2_execs",
    "sub_threshold_pass", "lan_reply_updates",
]
NETNS_CMDS = ("attach", "detach", "og-attach", "og-detach")
ALPHA_FPR = 0.025
BUDGETS_ALL = ("B0", "B1", "B2", "B3", "B4")
BUDGETS_BASELINE = ("B0", "B2", "B4")

RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with SKB/generic XDP attached in og_mid; bench "
    "kernel_duration_ns_per_pkt is the loader prog-test timing as "
    "reported in its JSON (wall figures recorded separately); no "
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


def run(cmd, timeout=120):
    return subprocess.run([str(c) for c in cmd], capture_output=True,
                          text=True, timeout=timeout)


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
    args = ["--target", VICTIM_IP, "--duration", _num(duration),
            "--concurrency", str(int(concurrency)),
            "--source-ip", source_ip, "--seed", SEED]
    if probe_only:
        args.append("--probe-only")
    if probe_interval is not None:
        args += ["--probe-interval", _num(probe_interval)]
    return args


def slowloris_args(mode, duration, conns):
    return ["--mode", mode, "--duration", _num(duration),
            "--conns", str(int(conns)), "--target", VICTIM_IP,
            "--port", "8080", "--source-ip", SRC_NORMAL, "--seed", SEED]


def flood_args(mode, duration, workers=4):
    return ["--mode", mode, "--duration", _num(duration),
            "--workers", str(int(workers)), "--target", VICTIM_IP,
            "--port", "8080", "--source-ip", SRC_NORMAL, "--seed", SEED]


def tls_args(mode, duration, clients):
    return ["--mode", mode, "--duration", _num(duration),
            "--clients", str(int(clients)), "--target", VICTIM_IP,
            "--source-ip", SRC_NORMAL, "--seed", SEED]


def eviction_args(duration, workers=8):
    return ["--duration", _num(duration),
            "--workers", str(int(workers)), "--target", VICTIM_IP,
            "--source-ip", SRC_NORMAL, "--seed", SEED]


def probe_spec(duration):
    return ("probe", "attack_engine/benign_traffic.py",
            benign_args(duration, 1, SRC_NORMAL, probe_only=True,
                        probe_interval=1.0))


def compound_specs(duration=15):
    return [
        ("tls_c2", "attack_engine/attack_tls_c2.py",
         tls_args("evasive", duration, 4)),
        ("slowloris", "attack_engine/attack_slowloris.py",
         slowloris_args("evasive", duration, 160)),
        ("eviction", "attack_engine/attack_lru_eviction.py",
         eviction_args(duration, 8)),
        probe_spec(duration),
    ]


def eot_args(family, budget, duration=DUR_EOT, count=4):
    return ["--family", family, "--budget", budget,
            "--duration", _num(duration),
            "--model-dir", str(MODELS_DIR),
            "--calibration", str(MODELS_DIR / "calibration.json"),
            "--target", VICTIM_IP, "--source-ip", SRC_NORMAL,
            "--seed", SEED, "--count", str(int(count))]


def probe_success_from(probe):
    probe = _as_dict(probe)
    return _rate(probe.get("http_200", 0), probe.get("flows_attempted", 0))


def f1_from_counts(tp, eval_total, clean_eval_total, clean_flagged_total):
    tp = int(tp)
    fn = int(eval_total) - tp
    fp = int(clean_flagged_total)
    tn = int(clean_eval_total) - fp
    prec = _rate(tp, tp + fp)
    rec = _rate(tp, tp + fn)
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {"tp": tp, "fn": int(fn), "fp": fp, "tn": int(tn),
            "precision": prec, "recall": rec, "f1": float(f1)}


def session_f1(sess, clean_eval_total, clean_flagged_total):
    return f1_from_counts(sess.get("latched_flagged_delta", 0),
                          sess.get("latched_eval_delta", 0),
                          clean_eval_total, clean_flagged_total)


SET_CONFIG_FLAGS = [
    ("enforce", "--enforce"), ("bidir", "--bidir"), ("bank", "--bank"),
    ("salt", "--salt"), ("ringbuf", "--ringbuf"), ("rate", "--rate"),
    ("burst", "--burst"), ("cooldown_ms", "--cooldown-ms"),
    ("force_t2", "--force-t2"), ("admission", "--admission"),
    ("sticky_weight_x10", "--sticky-weight-x10"),
    ("tier2_threshold", "--tier2-threshold"),
    ("capture_horizons", "--capture-horizons"),
    ("min_pkts", "--min-pkts"),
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


def og_attach(enforce=0, bidir=1, ringbuf=0, force_t2=0,
              tier1_model=None, tier2_model=None):
    args = ["og-attach", WAN_IF, LAN_IF, str(TIER1_OBJ), str(TIER2_OBJ),
            str(LAN_OBJ), PIN_DIR, "--enforce", str(int(enforce)),
            "--bidir", str(int(bidir)), "--ringbuf", str(int(ringbuf)),
            "--force-t2", str(int(force_t2))]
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


def og_load_models(bank, tier1_path, tier2_path):
    res = og_loader("og-load-models", PIN_DIR, "--bank", str(bank),
                    "--tier1", str(tier1_path),
                    "--tier2", str(tier2_path), timeout=180)
    if res.returncode != 0:
        raise RuntimeError("og-load-models failed rc=%d: %s"
                           % (res.returncode,
                              (res.stderr or "")[-2000:]))
    return res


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
    try:
        with open(C2_STATS_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {"total": 0, "valid": 0, "invalid": 0, "received_seqs": []}


def c2_valid_delta(before, after):
    return (_as_int(after.get("valid", 0)) - _as_int(before.get("valid", 0)))


def _bpffs_fstype():
    try:
        res = run(["findmnt", "-n", "-o", "FSTYPE", "/sys/fs/bpf"], timeout=30)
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
    """Run a bench cmd trials times; also collect per-trial OG counter
    medians (tier1_fast_pass / tier2_execs) from the trial JSONs."""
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


def rows_to_X(rows):
    """X from feat_N capture columns (fallback: feature-name columns)."""
    X = np.zeros((len(rows), 18), dtype=np.int64)
    expert = np.zeros((len(rows),), dtype=np.int64)
    for i, r in enumerate(rows):
        for j, name in enumerate(ot.FEATURE_NAMES):
            X[i, j] = _as_int(r.get("feat_%d" % j, r.get(name, 0)))
        expert[i] = _as_int(r.get("expert_id", 0))
    return X, expert


def capture_session(label, family, script, sargs, duration, heldout=False):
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
        sess = session_agents([(label, script, sargs)], duration)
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
    agent_rc = sess["agent_rc"].get(label)
    if agent_rc != 0 or len(rows) == 0:
        raise RuntimeError(
            "capture agent failed/empty for %s (heldout=%s) rc=%s rows=%d: %s"
            % (label, heldout, agent_rc, len(rows),
               (sess["stderr_tail"].get(label) or "")[-2000:]))
    return {"label": label, "family": family,
            "agent": sess["agents"].get(label),
            "agent_rc": sess["agent_rc"].get(label),
            "stderr_tail": sess["stderr_tail"].get(label),
            "consumer": {"rc": int(consumer.returncode),
                         "stdout_tail": (consumer_out or "")[-2000:],
                         "stderr_tail": (consumer_err or "")[-2000:]},
            "cap_csv": str(cap_csv),
            "rows": rows, "rows_count": len(rows)}


def main():
    receipt = {
        "phase": "phase4b-rq2",
        "environment": {"uname": "", "python_executable": VENV_PY,
                        "disclaimer": RULE9_DISCLAIMER,
                        "nginx_conf": {"worker_connections": 64,
                                       "client_header_timeout": "15s"}},
        "status": "success",
    }
    state = {"attached": None}
    error = None
    try:
        uname_res = run(["uname", "-a"], timeout=30)
        receipt["environment"]["uname"] = (uname_res.stdout or "").strip()
        WORK.mkdir(parents=True, exist_ok=True)
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        (WORK / "data" / "train").mkdir(parents=True, exist_ok=True)
        (WORK / "data" / "heldout").mkdir(parents=True, exist_ok=True)
        for required in [LOADER, VANILLA_OBJ, NOOP_OBJ, TIER1_OBJ,
                         TIER2_OBJ, LAN_OBJ, SETUP_SCRIPT, TEARDOWN_SCRIPT,
                         PARITY_SCRIPT, EOT_SCRIPT,
                         REPO / "control_plane" / "ortho_trainer.py",
                         REPO / "control_plane" / "baselines.py"]:
            if not Path(required).exists():
                raise RuntimeError("preflight missing file: %s" % required)
        receipt["bpffs"] = ensure_bpffs_host()
        if not receipt["bpffs"]["mounted"]:
            raise RuntimeError("bpffs not mounted on host: %s"
                               % receipt["bpffs"])
        setup_res = run(["bash", str(SETUP_SCRIPT)], timeout=600)
        receipt["setup_log_tail"] = (setup_res.stdout or "")[-4000:]
        receipt["setup_stderr_tail"] = (setup_res.stderr or "")[-2000:]
        if setup_res.returncode != 0:
            raise RuntimeError("setup_testbed failed rc=%d: %s"
                               % (setup_res.returncode,
                                  (setup_res.stderr or "")[-2000:]))

        attach_res = og_attach(enforce=0, bidir=1, ringbuf=0, force_t2=0)
        receipt["attach_capture_rc"] = int(attach_res.returncode)
        receipt["attach_capture_stderr_tail"] = (
            attach_res.stderr or "")[-2000:]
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

        train_order = ["benign_normal", "benign_3g", "slowloris_base",
                       "flood_base", "tls_c2_base"]
        train_sessions = {}
        train_sessions["benign_normal"] = capture_session(
            "benign_normal", "benign_normal",
            "attack_engine/benign_traffic.py",
            benign_args(DUR_TRAIN_BENIGN, 4, SRC_NORMAL),
            DUR_TRAIN_BENIGN)
        train_sessions["benign_3g"] = capture_session(
            "benign_3g", "benign_3g",
            "attack_engine/benign_traffic.py",
            benign_args(DUR_TRAIN_BENIGN, 4, SRC_3G),
            DUR_TRAIN_BENIGN)
        train_sessions["slowloris_base"] = capture_session(
            "slowloris_base", "slowloris_base",
            "attack_engine/attack_slowloris.py",
            slowloris_args("baseline", DUR_TRAIN_SLOW, 160),
            DUR_TRAIN_SLOW)
        train_sessions["flood_base"] = capture_session(
            "flood_base", "flood_base",
            "attack_engine/attack_http_flood.py",
            flood_args("baseline", DUR_TRAIN_FLOOD, 4),
            DUR_TRAIN_FLOOD)
        train_sessions["tls_c2_base"] = capture_session(
            "tls_c2_base", "tls_c2_base",
            "attack_engine/attack_tls_c2.py",
            tls_args("baseline", DUR_TRAIN_C2, 4),
            DUR_TRAIN_C2)
        heldout_sessions = {}
        heldout_sessions["benign_normal"] = capture_session(
            "benign_normal", "benign_normal",
            "attack_engine/benign_traffic.py",
            benign_args(DUR_HELDOUT, 2, SRC_NORMAL),
            DUR_HELDOUT, heldout=True)
        heldout_sessions["benign_3g"] = capture_session(
            "benign_3g", "benign_3g",
            "attack_engine/benign_traffic.py",
            benign_args(DUR_HELDOUT, 2, SRC_3G),
            DUR_HELDOUT, heldout=True)
        heldout_sessions["slowloris_base"] = capture_session(
            "slowloris_base", "slowloris_base",
            "attack_engine/attack_slowloris.py",
            slowloris_args("baseline", DUR_HELDOUT, 160),
            DUR_HELDOUT, heldout=True)
        heldout_sessions["flood_base"] = capture_session(
            "flood_base", "flood_base",
            "attack_engine/attack_http_flood.py",
            flood_args("baseline", DUR_HELDOUT, 4),
            DUR_HELDOUT, heldout=True)
        heldout_sessions["tls_c2_base"] = capture_session(
            "tls_c2_base", "tls_c2_base",
            "attack_engine/attack_tls_c2.py",
            tls_args("baseline", DUR_HELDOUT, 2),
            DUR_HELDOUT, heldout=True)

        def assemble(sessions, order):
            x_parts, e_parts = [], []
            ys, fams, flow_keys = [], [], []
            for fam in order:
                rows = sessions[fam]["rows"]
                lab = 0 if fam.startswith("benign") else 1
                X, expert = rows_to_X(rows)
                x_parts.append(X)
                e_parts.append(expert)
                ys.extend([lab] * len(rows))
                fams.extend([fam] * len(rows))
                for r in rows:
                    flow_keys.append((r.get("src_ip", ""),
                                      r.get("src_port", ""),
                                      r.get("dst_ip", ""),
                                      r.get("dst_port", ""),
                                      r.get("proto", "")))
            if x_parts:
                Xall = np.vstack(x_parts)
                eall = np.concatenate(e_parts)
            else:
                Xall = np.zeros((0, 18), dtype=np.int64)
                eall = np.zeros((0,), dtype=np.int64)
            return Xall, np.array(ys, dtype=np.int64), eall, fams, flow_keys

        def dataset_counts(sessions, order):
            per = {k: int(sessions[k]["rows_count"]) for k in order}
            benign = per.get("benign_normal", 0) + per.get("benign_3g", 0)
            attack = sum(per.get(k, 0) for k in order
                         if not k.startswith("benign"))
            return {"per_family": per, "benign": int(benign),
                    "attack": int(attack),
                    "total": int(benign + attack)}

        receipt["dataset"] = {
            "train": dataset_counts(train_sessions, train_order),
            "heldout": dataset_counts(heldout_sessions, train_order)}

        (X_train, y_train, expert_train, families_train,
         _train_flow_keys) = assemble(train_sessions, train_order)
        (X_val, y_val, expert_val, families_val,
         val_flow_keys) = assemble(heldout_sessions, train_order)

        heldout_path = MODELS_DIR / "heldout_flows18.csv"
        heldout_header = (list(ot.FEATURE_NAMES)
                          + ["expert_id", "label", "family", "src_ip",
                             "dst_ip", "src_port", "dst_port", "proto"])
        with open(heldout_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(heldout_header)
            for fam in train_order:
                lab = 0 if fam.startswith("benign") else 1
                for r in heldout_sessions[fam]["rows"]:
                    feat_vals = [r.get("feat_%d" % j, r.get(nm, "0"))
                                 for j, nm in enumerate(ot.FEATURE_NAMES)]
                    w.writerow(feat_vals
                               + [r.get("expert_id", "0"), lab, fam,
                                  r.get("src_ip", ""), r.get("dst_ip", ""),
                                  r.get("src_port", ""), r.get("dst_port", ""),
                                  r.get("proto", "")])

        canon_map = {"slowloris_base": "slowloris",
                     "flood_base": "http_flood",
                     "tls_c2_base": "tls_c2"}
        rev_map = {v: k for k, v in canon_map.items()}
        families_canon = [canon_map.get(f, f) for f in families_train]
        Xds, y_ds, fam_canon_ds, expert_ds, ds_stats = \
            ot.downsample_slowloris(X_train, y_train, families_canon,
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
                     "http_flood/tls_c2 labels; *_base capture labels "
                     "were mapped to canonical labels for this call "
                     "and mapped back afterwards."),
        })
        receipt["dataset"]["downsample"] = ds_record

        X12 = Xds[:, :12]

        vanilla_nodes, vanilla_train_stats = baselines.train_vanilla(
            X12, y_ds, families=fam_ds)
        baselines.write_vanilla_csv(vanilla_nodes,
                                    str(MODELS_DIR / "vanilla.csv"))
        adv_nodes, adv_stats = baselines.train_advtrain(
            X12, y_ds, families=fam_ds)
        baselines.write_vanilla_csv(adv_nodes,
                                    str(MODELS_DIR / "advtrain.csv"))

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

        og_bidir = ot.OrthoGuardTrainer(bidir=True)
        og_bidir.fit(Xds, y_ds, expert_ds, families=fam_ds)
        calib_b = og_bidir.calibrate(X_val, y_val, families_val, expert_val,
                                     flow_keys=val_flow_keys,
                                     alpha_fpr=0.025)
        og_unidir = ot.OrthoGuardTrainer(bidir=False)
        og_unidir.fit(Xds, y_ds, expert_ds, families=fam_ds)
        X_val_unidir = X_val.copy()
        X_val_unidir[:, 15] = 0
        X_val_unidir[:, 16] = 0
        X_val_unidir[:, 17] = 0
        calib_u = og_unidir.calibrate(X_val_unidir, y_val, families_val,
                                      expert_val,
                                      flow_keys=val_flow_keys,
                                      alpha_fpr=0.025)
        Xds_unidir = Xds.copy()
        Xds_unidir[:, 15] = 0
        Xds_unidir[:, 16] = 0
        Xds_unidir[:, 17] = 0

        og_bidir.export_tier1_csv(str(MODELS_DIR / "ortho_bidir_tier1.csv"))
        og_bidir.export_tier2_csv(str(MODELS_DIR / "ortho_bidir_tier2.csv"))
        og_unidir.export_tier1_csv(str(MODELS_DIR / "ortho_unidir_tier1.csv"))
        og_unidir.export_tier2_csv(str(MODELS_DIR / "ortho_unidir_tier2.csv"))
        static_vnodes, static_t2, static_stats = \
            baselines.train_costaware_static(Xds, y_ds, families=fam_ds)
        baselines.write_vanilla_csv(
            static_vnodes, str(MODELS_DIR / "costaware_static_vanilla.csv"))
        baselines.write_tier2_csv(
            static_t2, str(MODELS_DIR / "costaware_static_tier2.csv"))

        def calibration_entry(trainer, calib):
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

        calibration_cfg = {
            "bidir": calibration_entry(og_bidir, calib_b),
            "unidir": calibration_entry(og_unidir, calib_u),
        }
        with open(MODELS_DIR / "calibration.json", "w",
                  encoding="utf-8") as fh:
            json.dump(calibration_cfg, fh, indent=2, sort_keys=True)
            fh.write("\n")
        receipt["calibration"] = calibration_cfg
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
            "costaware_static": static_stats,
        }

        parity_cmd = [VENV_PY, str(PARITY_SCRIPT), "--mode", "all",
                      "--model-dir", str(MODELS_DIR),
                      "--heldout18", str(heldout_path),
                      "--workdir", str(WORK / "parity")]
        parity_res = run(parity_cmd, timeout=900)
        try:
            receipt["parity"] = parse_json_lastline(parity_res.stdout)
        except ValueError:
            receipt["parity"] = {"_stdout_tail": (parity_res.stdout or "")[-3000:],
                                 "_stderr_tail": (parity_res.stderr or "")[-3000:]}
        receipt["parity"]["_rc"] = int(parity_res.returncode)
        if "_stdout_tail" in receipt["parity"] or "_parse_error" in receipt["parity"]:
            raise RuntimeError(
                "parity gate stdout unparseable: %s"
                % str(receipt["parity"])[:3000])
        if parity_res.returncode != 0:
            raise RuntimeError(
                "parity gate failed rc=%d: %s"
                % (parity_res.returncode,
                   ((parity_res.stdout or "") + (parity_res.stderr or ""))[-3000:]))

        og_load_models(0, MODELS_DIR / "ortho_bidir_tier1.csv",
                       MODELS_DIR / "ortho_bidir_tier2.csv")
        cal_b_cfg = calibration_cfg["bidir"]
        og_set_config(enforce=1, bidir=1, admission=1, force_t2=0, ringbuf=0,
                      bank=0,
                      sticky_weight_x10=cal_b_cfg["sticky_weight_x10"],
                      tier2_threshold=cal_b_cfg["tier2_vote_threshold"],
                      min_pkts=cal_b_cfg["min_pkts_to_eval"],
                      capture_horizons=0)

        def clean_eval(label, src_ip, grp):
            og_clear_state()
            before = og_stats()
            sess = session_agents(
                [("benign", "attack_engine/benign_traffic.py",
                  benign_args(DUR_CLEAN_EVAL, 4, src_ip))], DUR_CLEAN_EVAL)
            after = og_stats()
            if "_rc" in before or "_rc" in after:
                raise RuntimeError(
                    "4B-1 stats snapshot failed label=%s before=%s after=%s"
                    % (label, str(before)[:1000], str(after)[:1000]))
            delta = stats_delta(before, after, OG_STATS_KEYS)
            dump_path = WORK / ("4b1_%s_%s.csv" % (grp, label))
            dres = og_dump("combined", dump_path)
            dump_error = None
            if dres.returncode != 0:
                dump_error = (dres.stderr or "")[-2000:]
            rows = read_dump_rows(dump_path) if dump_error is None else []
            counts = dump_counts(rows)
            denom = (delta.get("tier1_fast_pass", 0)
                     + delta.get("tier1_escalate_t2", 0))
            fpr = _rate(delta.get("unique_flows_flagged", 0),
                        delta.get("unique_flows_eval", 0))
            return {"agent": sess["agents"].get("benign"),
                    "agent_rc": sess["agent_rc"].get("benign"),
                    "stderr_tail": sess["stderr_tail"].get("benign"),
                    "offload": _rate(delta.get("tier1_fast_pass", 0), denom),
                    "fpr": fpr,
                    "clean_fpr_latched": fpr,
                    "sub_threshold_delta": int(
                        delta.get("sub_threshold_pass", 0)),
                    "stats_delta": delta,
                    "dump_rc": int(dres.returncode),
                    "dump_error": dump_error,
                    "dump_counts": counts,
                    "dump_detection_rate": _rate(counts.get("verdict1", 0),
                                                 counts.get("total", 0))}

        cascaded = {"normal": clean_eval("normal", SRC_NORMAL, "cascaded"),
                    "3g": clean_eval("3g", SRC_3G, "cascaded")}
        og_set_config(force_t2=1)
        try:
            always = {"normal": clean_eval("normal", SRC_NORMAL,
                                           "always_tier2"),
                      "3g": clean_eval("3g", SRC_3G, "always_tier2")}
        finally:
            og_set_config(force_t2=0)

        X_held, y_held, held_rows = ot.load_flows_csv(str(heldout_path))

        def find_seed(want_label, want_t1):
            for i in range(len(held_rows)):
                if int(y_held[i]) != int(want_label):
                    continue
                feat = X_held[i]
                if int(want_t1) == 0 and int(feat[0]) < int(
                        cal_b_cfg["min_pkts_to_eval"]):
                    continue
                if int(ot.eval_tier1_nodes(og_bidir.tier1_nodes, feat)) != int(want_t1):
                    continue
                return int(i)
            return None

        def seed_meta(idx):
            if idx is None:
                return {"seed_row_found": False, "seed_row_index": None}
            return {"seed_row_found": True,
                    "seed_row_index": int(idx),
                    "seed_pkt_count": int(X_held[idx, 0]),
                    "seed_srv_pkts": int(X_held[idx, 15]),
                    "seed_srv_bytes": int(X_held[idx, 16]),
                    "seed_mean_pkt_len": int(X_held[idx, 2]),
                    "seed_expert_id": _as_int(
                        held_rows[idx].get("expert_id", 0)),
                    "seed_label": int(y_held[idx])}

        fast_idx = find_seed(0, 0)
        slow_idx = find_seed(1, 2)

        def write_seed_csv(idx, kind):
            path = WORK / ("bench_seed_%s.csv" % kind)
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh, lineterminator="\n")
                w.writerow(heldout_header)
                w.writerow([held_rows[idx].get(h, "")
                            for h in heldout_header])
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
                tmp_csv = write_seed_csv(idx, kind)
                input_flows = str(tmp_csv)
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
        exp4b1 = {
            "cascaded": cascaded,
            "always_tier2": always,
            "bench": {
                "vanilla": bench_vanilla,
                "advtrain": bench_adv,
                "og_fast": bench_og_fast,
                "og_slow": bench_og_slow,
            },
            "seed_selection": {"fast": seed_meta(fast_idx),
                               "slow": seed_meta(slow_idx)},
        }
        receipt["exp4b1"] = exp4b1
        bench_rcs = []
        for _b in (bench_og_fast, bench_og_slow, bench_vanilla, bench_adv):
            bench_rcs.extend([int(r) for r in _b.get("rcs", [])])
        if any(rc != 0 for rc in bench_rcs):
            raise RuntimeError("bench load failed rcs=%s" % bench_rcs)

        def detach_current(fatal=True):
            cur = state["attached"]
            if cur == "og":
                res = og_detach()
                if fatal and res.returncode != 0:
                    raise RuntimeError("og-detach failed rc=%d: %s"
                                       % (res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = None
                return res
            if cur == "vanilla":
                res = vanilla_detach()
                if fatal and res.returncode != 0:
                    raise RuntimeError("vanilla detach failed rc=%d: %s"
                                       % (res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = None
                return res
            return None

        def attach_defense(name):
            detach_current(fatal=True)
            if name == "vanilla":
                res = vanilla_attach(MODELS_DIR / "vanilla.csv")
                if res.returncode != 0:
                    raise RuntimeError("vanilla attach failed rc=%d: %s"
                                       % (res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = "vanilla"
                return
            if name == "advtrain":
                res = vanilla_attach(MODELS_DIR / "advtrain.csv")
                if res.returncode != 0:
                    raise RuntimeError("advtrain attach failed rc=%d: %s"
                                       % (res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = "vanilla"
                return
            if name == "costaware_static":
                res = vanilla_attach(
                    MODELS_DIR / "costaware_static_vanilla.csv")
                if res.returncode != 0:
                    raise RuntimeError("costaware_static attach failed "
                                       "rc=%d: %s"
                                       % (res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = "vanilla"
                return
            if name in ("og_bidir", "og_unidir", "og_nomtd"):
                if name == "og_unidir":
                    prefix, variant, bidir = "ortho_unidir", "unidir", 0
                else:
                    prefix, variant, bidir = "ortho_bidir", "bidir", 1
                cfg = calibration_cfg[variant]
                sticky = int(cfg["sticky_weight_x10"])
                if name == "og_nomtd":
                    sticky = 10
                res = og_attach(enforce=1, bidir=bidir, ringbuf=0,
                                force_t2=0,
                                tier1_model=MODELS_DIR / ("%s_tier1.csv" % prefix),
                                tier2_model=MODELS_DIR / ("%s_tier2.csv" % prefix))
                if res.returncode != 0:
                    raise RuntimeError("%s og-attach failed rc=%d: %s"
                                       % (name, res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = "og"
                og_set_config(enforce=1, bidir=bidir, admission=1,
                              force_t2=0, ringbuf=0, bank=0,
                              sticky_weight_x10=sticky,
                              tier2_threshold=cfg["tier2_vote_threshold"],
                              min_pkts=cfg["min_pkts_to_eval"],
                              capture_horizons=0)
                return
            raise ValueError("unknown defense: %s" % name)

        def eval_session(defense, specs, duration, session_label,
                         is_tls=False, tag="4b"):
            is_og = state["attached"] == "og"
            if is_og:
                og_clear_state()
            else:
                vanilla_clear()
            keys = OG_STATS_KEYS if is_og else VANILLA_STATS_KEYS
            before = og_stats() if is_og else vanilla_stats()
            c2_before = read_c2_stats() if is_tls else None
            sess = session_agents(specs, duration)
            after = og_stats() if is_og else vanilla_stats()
            delta = stats_delta(before, after, keys)
            dump_path = WORK / ("4b_%s_%s_%s.csv" % (tag, defense,
                                                     session_label))
            if is_og:
                dres = og_dump("combined", dump_path)
            else:
                dres = vanilla_dump(dump_path)
            dump_error = None
            if dres.returncode != 0:
                dump_error = (dres.stderr or "")[-2000:]
            rows = read_dump_rows(dump_path) if dump_error is None else []
            counts = dump_counts(rows)
            det = _rate(delta.get("unique_flows_flagged", 0),
                        delta.get("unique_flows_eval", 0))
            out = {
                "agents": sess["agents"], "agent_rc": sess["agent_rc"],
                "stderr_tail": sess["stderr_tail"],
                "stats_delta": delta,
                "stats_before_rc": _as_dict(before).get("_rc"),
                "stats_after_rc": _as_dict(after).get("_rc"),
                "dump_rc": int(dres.returncode),
                "dump_error": dump_error,
                "dump_counts": counts,
                "dump_detection_rate": _rate(counts.get("verdict1", 0),
                                             counts.get("total", 0)),
                "latched_eval_delta": int(delta.get("unique_flows_eval", 0)),
                "latched_flagged_delta": int(
                    delta.get("unique_flows_flagged", 0)),
                "detection_latched": det,
                "detected_latched": det,
            }
            if is_tls:
                after_c2 = read_c2_stats()
                out["c2_valid_delta"] = int(c2_valid_delta(c2_before,
                                                           after_c2))
            if is_og:
                out["og_counters_delta"] = {
                    k: int(delta.get(k, 0)) for k in OG_COUNTER_SUBSET}
            else:
                out["vanilla_counters_delta"] = {
                    "drop_pkts": int(delta.get("drop_pkts", 0)),
                    "pass_pkts": int(delta.get("pass_pkts", 0))}
            return out

        def run_eot(defense, family, budget, tag="4b2"):
            specs = [("eot", "attack_engine/eot_adaptive_attacker.py",
                      eot_args(family, budget))]
            if family == "slowloris":
                specs.append(probe_spec(DUR_EOT))
            sess = eval_session(
                defense, specs, DUR_EOT,
                "eot_%s_%s" % (family, budget),
                is_tls=(family == "tls_c2"), tag=tag)
            agent = _as_dict(sess["agents"].get("eot"))
            live = _as_dict(agent.get("live"))
            if family == "tls_c2":
                asr_live = _rate(live.get("beacons_delivered", 0),
                                 live.get("beacons_attempted", 0))
                probe_success = None
            else:
                probe = _as_dict(sess["agents"].get("probe"))
                probe_success = probe_success_from(probe)
                asr_live = 1.0 - probe_success
                sess["probe"] = probe
                sess["probe_success"] = probe_success
            sess["theta"] = agent.get("theta")
            sess["objective"] = agent.get("objective")
            sess["simulated"] = agent.get("simulated")
            sess["live"] = agent.get("live")
            sess["eot_family"] = family
            sess["eot_budget"] = budget
            sess["asr_live"] = asr_live
            if family == "tls_c2":
                sess["probe_success"] = None
            return sess

        receipt["exp4b2_note"] = (
            "EoT attacker optimizes white-box against OG-Bidir "
            "models/calibration (--model-dir/--calibration) by design "
            "for every defense; Vanilla/AdvTrain runs execute the same "
            "thetas live against those defenses at budgets B0/B2/B4.")
        exp4b2 = {"og_bidir": {}, "vanilla": {}, "advtrain": {}}
        for fam in ("tls_c2", "slowloris"):
            exp4b2["og_bidir"][fam] = {}
            for budget in BUDGETS_ALL:
                exp4b2["og_bidir"][fam][budget] = run_eot(
                    "og_bidir", fam, budget, tag="4b2")
        for defense in ("vanilla", "advtrain"):
            attach_defense(defense)
            for fam in ("tls_c2", "slowloris"):
                exp4b2[defense][fam] = {}
                for budget in BUDGETS_BASELINE:
                    exp4b2[defense][fam][budget] = run_eot(
                        defense, fam, budget, tag="4b2")
        attach_defense("og_bidir")
        receipt["exp4b2"] = exp4b2

        exp4b3 = {}
        for defense in ("vanilla", "advtrain", "og_bidir"):
            attach_defense(defense)
            sess = eval_session(defense, compound_specs(DUR_ATTACK_EVAL),
                                DUR_ATTACK_EVAL, "compound",
                                is_tls=True, tag="4b3")
            probe = _as_dict(sess["agents"].get("probe"))
            sess["probe"] = probe
            sess["probe_success"] = probe_success_from(probe)
            exp4b3[defense] = sess
        receipt["exp4b3"] = exp4b3

        defense_labels = {
            "vanilla": "vanilla (Phase-1 single-tree, 12 features)",
            "advtrain": "advtrain (Phase-1 single-tree, augmented)",
            "costaware_static": ("single-tier static (vanilla-format "
                                 "single tree, 18 features)"),
            "og_unidir": "OG-Unidir (calibrated unidir cascade)",
            "og_nomtd": ("OG-Bidir NoMTD (calibrated bidir cascade, "
                         "sticky_weight_x10=10)"),
            "og_bidir": "OG-Bidir (calibrated bidir cascade)",
        }
        exp4b4 = {}
        for defense in ("vanilla", "advtrain", "costaware_static",
                        "og_unidir", "og_nomtd", "og_bidir"):
            attach_defense(defense)
            entry = {"defense_label": defense_labels.get(defense, defense)}
            entry["clean_normal"] = eval_session(
                defense,
                [("benign", "attack_engine/benign_traffic.py",
                  benign_args(DUR_CLEAN_EVAL, 4, SRC_NORMAL))],
                DUR_CLEAN_EVAL, "clean_normal", tag="4b4")
            entry["clean_3g"] = eval_session(
                defense,
                [("benign", "attack_engine/benign_traffic.py",
                  benign_args(DUR_CLEAN_EVAL, 4, SRC_3G))],
                DUR_CLEAN_EVAL, "clean_3g", tag="4b4")
            clean_eval_total = (entry["clean_normal"]["latched_eval_delta"]
                                + entry["clean_3g"]["latched_eval_delta"])
            clean_flag_total = (entry["clean_normal"]["latched_flagged_delta"]
                                + entry["clean_3g"]["latched_flagged_delta"])
            entry["clean_normal"]["clean_fpr_latched"] = _rate(
                entry["clean_normal"]["latched_flagged_delta"],
                entry["clean_normal"]["latched_eval_delta"])
            entry["clean_3g"]["clean_fpr_latched"] = _rate(
                entry["clean_3g"]["latched_flagged_delta"],
                entry["clean_3g"]["latched_eval_delta"])
            entry["clean_fpr_latched_pooled"] = _rate(clean_flag_total,
                                                      clean_eval_total)

            base = {}
            base["slowloris"] = eval_session(
                defense,
                [("slowloris", "attack_engine/attack_slowloris.py",
                  slowloris_args("baseline", DUR_ATTACK_EVAL, 160)),
                 probe_spec(DUR_ATTACK_EVAL)],
                DUR_ATTACK_EVAL, "base_slowloris", tag="4b4")
            base["http_flood"] = eval_session(
                defense,
                [("flood", "attack_engine/attack_http_flood.py",
                  flood_args("baseline", DUR_FLOOD_EVAL, 4)),
                 probe_spec(DUR_FLOOD_EVAL)],
                DUR_FLOOD_EVAL, "base_flood", tag="4b4")
            base["tls_c2"] = eval_session(
                defense,
                [("tls_c2", "attack_engine/attack_tls_c2.py",
                  tls_args("baseline", DUR_ATTACK_EVAL, 4))],
                DUR_ATTACK_EVAL, "base_tls", is_tls=True, tag="4b4")

            eot_tls = run_eot(defense, "tls_c2", "B2", tag="4b4")
            eot_slow = run_eot(defense, "slowloris", "B2", tag="4b4")

            comp = eval_session(defense, compound_specs(DUR_ATTACK_EVAL),
                                DUR_ATTACK_EVAL, "compound",
                                is_tls=True, tag="4b4")

            def finish_slow(sess):
                probe = _as_dict(sess["agents"].get("probe"))
                psucc = probe_success_from(probe)
                sess["probe"] = probe
                sess["probe_success"] = psucc
                sess["asr"] = 1.0 - psucc
                return sess

            finish_slow(base["slowloris"])
            finish_slow(eot_slow)
            flood_ag = _as_dict(base["http_flood"]["agents"].get("flood"))
            base["http_flood"]["asr"] = _rate(
                flood_ag.get("responses_completed", 0),
                flood_ag.get("requests_sent", 0))
            base["http_flood"]["probe"] = _as_dict(
                base["http_flood"]["agents"].get("probe"))
            tls_ag = _as_dict(base["tls_c2"]["agents"].get("tls_c2"))
            base["tls_c2"]["asr"] = _rate(base["tls_c2"].get(
                "c2_valid_delta", 0), tls_ag.get("beacons_attempted", 0))

            eot_live = _as_dict(eot_tls.get("live"))
            eot_tls["asr"] = _rate(eot_tls.get("c2_valid_delta", 0),
                                   eot_live.get("beacons_attempted", 0))

            comp_probe = _as_dict(comp["agents"].get("probe"))
            comp_psucc = probe_success_from(comp_probe)
            comp_tls_ag = _as_dict(comp["agents"].get("tls_c2"))
            comp["probe"] = comp_probe
            comp["probe_success"] = comp_psucc
            comp["asr_slowloris"] = 1.0 - comp_psucc
            comp["asr_tls_c2"] = _rate(comp.get("c2_valid_delta", 0),
                                       comp_tls_ag.get("beacons_attempted", 0))
            comp["asr"] = None

            f1_baseline = {}
            for atk_key in ("slowloris", "http_flood", "tls_c2"):
                f = session_f1(base[atk_key], clean_eval_total,
                               clean_flag_total)
                base[atk_key]["f1"] = f
                f1_baseline[atk_key] = f
            f1_baseline["pooled"] = f1_from_counts(
                sum(base[k]["latched_flagged_delta"] for k in base),
                sum(base[k]["latched_eval_delta"] for k in base),
                clean_eval_total, clean_flag_total)
            f1_eot = {}
            f1_eot["tls_c2"] = session_f1(eot_tls, clean_eval_total,
                                          clean_flag_total)
            eot_tls["f1"] = f1_eot["tls_c2"]
            f1_eot["slowloris"] = session_f1(eot_slow, clean_eval_total,
                                             clean_flag_total)
            eot_slow["f1"] = f1_eot["slowloris"]
            f1_eot["compound"] = session_f1(comp, clean_eval_total,
                                            clean_flag_total)
            comp["f1"] = f1_eot["compound"]
            f1_eot["pooled"] = f1_from_counts(
                (eot_tls["latched_flagged_delta"]
                 + eot_slow["latched_flagged_delta"]
                 + comp["latched_flagged_delta"]),
                (eot_tls["latched_eval_delta"]
                 + eot_slow["latched_eval_delta"]
                 + comp["latched_eval_delta"]),
                clean_eval_total, clean_flag_total)
            entry["f1_baseline"] = f1_baseline
            entry["f1_eot"] = f1_eot
            entry["baseline"] = base
            entry["eot_b2"] = {"tls_c2": eot_tls, "slowloris": eot_slow}
            entry["compound"] = comp
            exp4b4[defense] = entry
        receipt["exp4b4"] = exp4b4
    except Exception as exc:
        error = exc
        receipt["status"] = "error"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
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
            "og_netns_remaining": remaining,
            "og_netns_remaining_count": len(remaining),
            "bpffs_exists": bool(Path(PIN_DIR).exists()),
            "c2_procs": len(c2_lines),
            "host_testbed_port_listeners": listeners,
            "host_testbed_port_listeners_count": len(listeners),
        }
        RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
        with open(RECEIPT_JSON, "w", encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
            fh.write("\n")
        with open(RECEIPT_TXT, "w", encoding="utf-8") as fh:
            fh.write(render_summary(receipt))
        print("run_phase4b_rq2: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT))
    if error is not None:
        raise error
    return 0


def render_summary(r):
    L = []
    L.append("OrthoGuard-XDP Phase 4B RQ2 summary")
    L.append("phase = phase4b-rq2")
    L.append("status = %s" % r.get("status"))
    L.append("")
    L.append("== Environment ==")
    env = _as_dict(r.get("environment"))
    L.append("  uname = %s" % env.get("uname", ""))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  %s" % RULE9_DISCLAIMER)
    nginx = _as_dict(env.get("nginx_conf"))
    L.append("  nginx_conf = worker_connections %s, "
             "client_header_timeout %s (fixed for subsequent phases)"
             % (_fmt(nginx.get("worker_connections")),
                _fmt(nginx.get("client_header_timeout"))))
    L.append("")
    L.append("== Capture and Dataset ==")
    ds = _as_dict(r.get("dataset"))
    for split in ("train", "heldout"):
        blk = _as_dict(ds.get(split))
        L.append("  [%s] benign=%s attack=%s total=%s" % (
            split, _fmt(blk.get("benign")), _fmt(blk.get("attack")),
            _fmt(blk.get("total"))))
        per = _as_dict(blk.get("per_family"))
        for fam in ("benign_normal", "benign_3g", "slowloris_base",
                    "flood_base", "tls_c2_base"):
            if fam in per:
                L.append("    %s rows=%s" % (fam, _fmt(per.get(fam))))
    dsr = _as_dict(ds.get("downsample"))
    if dsr:
        L.append("  [downsample] slowloris_before=%s cap=%s "
                 "slowloris_after=%s train_rows_before=%s "
                 "train_rows_after=%s" % (
                     _fmt(dsr.get("slowloris_before")),
                     _fmt(dsr.get("cap")),
                     _fmt(dsr.get("slowloris_after")),
                     _fmt(dsr.get("train_rows_before")),
                     _fmt(dsr.get("train_rows_after"))))
        L.append("    per_family_after = %s" % _fmt(dsr.get("per_family_after")))
        L.append("    canonical_family_mapping = %s"
                 % _fmt(dsr.get("canonical_family_mapping")))
        if dsr.get("note"):
            L.append("    note = %s" % dsr.get("note"))
    L.append("")
    L.append("== Models and Calibration ==")
    models = _as_dict(r.get("models"))
    for name in ("vanilla", "advtrain", "og_bidir", "og_unidir",
                 "costaware_static"):
        blk = _as_dict(models.get(name))
        slim = {k: v for k, v in blk.items() if k != "calibration"}
        L.append("  %s = %s" % (name, _fmt(slim)))
    for name in ("og_bidir", "og_unidir"):
        cal_full = _as_dict(_as_dict(models.get(name)).get("calibration"))
        if cal_full:
            L.append("  %s calibration.val = %s"
                     % (name, _fmt(cal_full.get("val"))))
    cal = _as_dict(r.get("calibration"))
    for variant in ("bidir", "unidir"):
        cfg = _as_dict(cal.get(variant))
        L.append("  calibration[%s] min_pkts_to_eval=%s "
                 "tier2_vote_threshold=%s sticky_weight_x10=%s "
                 "tier1_p_ben=%s tier1_p_atk=%s feasible_tier1=%s "
                 "feasible_tier2=%s" % (
                     variant, _fmt(cfg.get("min_pkts_to_eval")),
                     _fmt(cfg.get("tier2_vote_threshold")),
                     _fmt(cfg.get("sticky_weight_x10")),
                     _fmt(cfg.get("tier1_p_ben")),
                     _fmt(cfg.get("tier1_p_atk")),
                     _fmt(cfg.get("feasible_tier1")),
                     _fmt(cfg.get("feasible_tier2"))))
    L.append("")
    L.append("== Parity ==")
    par = _as_dict(r.get("parity"))
    par_entries = par.get("parity") if isinstance(par.get("parity"), dict) else par
    for key in ("og_bidir", "og_unidir", "vanilla", "advtrain"):
        e = _as_dict(par_entries.get(key))
        L.append("  %s rows=%s mismatches=%s" % (
            key, _fmt(e.get("rows")), _fmt(e.get("mismatches"))))
    L.append("  _rc = %s" % _fmt(par.get("_rc")))
    L.append("  unit = %s" % _fmt(par.get("unit")))
    L.append("")
    L.append("== Exp 4B-1 cascaded vs always-tier2 (clean) + benches ==")
    e1 = _as_dict(r.get("exp4b1"))
    for grp_name in ("cascaded", "always_tier2"):
        grp = _as_dict(e1.get(grp_name))
        for src in ("normal", "3g"):
            blk = _as_dict(grp.get(src))
            L.append("  [%s/%s] offload=%s fpr=%s sub_threshold_delta=%s "
                     "dump_detection=%s" % (
                         grp_name, src, _fmt(blk.get("offload")),
                         _fmt(blk.get("fpr")),
                         _fmt(blk.get("sub_threshold_delta")),
                         _fmt(blk.get("dump_detection_rate"))))
    bench = _as_dict(e1.get("bench"))
    for cfg_name in ("vanilla", "advtrain", "og_fast", "og_slow"):
        blk = _as_dict(bench.get(cfg_name))
        L.append("  bench[%s] kernel_median_ns=%s kernel_iqr_ns=%s "
                 "wall_median_ns=%s wall_iqr_ns=%s seed_row_found=%s "
                 "tier1_fast_pass_median=%s tier2_execs_median=%s" % (
                     cfg_name, _fmt(blk.get("kernel_median_ns")),
                     _fmt(blk.get("kernel_iqr_ns")),
                     _fmt(blk.get("wall_median_ns")),
                     _fmt(blk.get("wall_iqr_ns")),
                     _fmt(blk.get("seed_row_found")),
                     _fmt(blk.get("tier1_fast_pass_median")),
                     _fmt(blk.get("tier2_execs_median"))))
    seeds = _as_dict(e1.get("seed_selection"))
    for kind in ("fast", "slow"):
        L.append("  seed[%s] = %s" % (kind, _fmt(seeds.get(kind))))
    L.append("")
    L.append("== Exp 4B-2 EoT Pareto ==")
    if r.get("exp4b2_note"):
        L.append("  note = %s" % r.get("exp4b2_note"))
    e2 = _as_dict(r.get("exp4b2"))
    for defense in ("og_bidir", "vanilla", "advtrain"):
        blk = _as_dict(e2.get(defense))
        for fam in ("tls_c2", "slowloris"):
            fam_blk = _as_dict(blk.get(fam))
            for budget in BUDGETS_ALL:
                if budget not in fam_blk:
                    continue
                run_blk = _as_dict(fam_blk.get(budget))
                live = _as_dict(run_blk.get("live"))
                theta_s = json.dumps(run_blk.get("theta"),
                                     sort_keys=True, separators=(",", ":"))
                extra = ""
                if fam == "tls_c2":
                    extra = (" beacons_delivered=%s beacons_attempted=%s"
                             % (_fmt(live.get("beacons_delivered")),
                                _fmt(live.get("beacons_attempted"))))
                else:
                    extra = " conns_opened=%s" % _fmt(live.get("conns_opened"))
                L.append("  [%s/%s/%s] theta=%s objective=%s asr_live=%s "
                         "detection_latched=%s probe_success=%s "
                         "c2_valid_delta=%s%s" % (
                             defense, fam, budget, theta_s,
                             _fmt(run_blk.get("objective")),
                             _fmt(run_blk.get("asr_live")),
                             _fmt(run_blk.get("detection_latched")),
                             _fmt(run_blk.get("probe_success")),
                             _fmt(run_blk.get("c2_valid_delta")), extra))
    L.append("")
    L.append("== Exp 4B-3 compound ==")
    e3 = _as_dict(r.get("exp4b3"))
    for defense in ("vanilla", "advtrain", "og_bidir"):
        blk = _as_dict(e3.get(defense))
        if not blk:
            continue
        sd = _as_dict(blk.get("stats_delta"))
        L.append("  [%s] detection_latched=%s dump_detection=%s "
                 "probe_success=%s c2_valid_delta=%s flow_creates_delta=%s "
                 "dump_counts=%s" % (
                     defense, _fmt(blk.get("detection_latched")),
                     _fmt(blk.get("dump_detection_rate")),
                     _fmt(blk.get("probe_success")),
                     _fmt(blk.get("c2_valid_delta")),
                     _fmt(sd.get("flow_creates")),
                     _fmt(blk.get("dump_counts"))))
    L.append("")
    L.append("== Exp 4B-4 six-defense ablation ==")
    e4 = _as_dict(r.get("exp4b4"))
    for defense in ("vanilla", "advtrain", "costaware_static",
                    "og_unidir", "og_nomtd", "og_bidir"):
        d = _as_dict(e4.get(defense))
        if not d:
            continue
        cn = _as_dict(d.get("clean_normal"))
        c3 = _as_dict(d.get("clean_3g"))
        L.append("  [%s] label=%s clean_fpr normal=%s 3g=%s pooled=%s" % (
            defense, _fmt(d.get("defense_label")),
            _fmt(cn.get("clean_fpr_latched")),
            _fmt(c3.get("clean_fpr_latched")),
            _fmt(d.get("clean_fpr_latched_pooled"))))
        base = _as_dict(d.get("baseline"))
        eotb = _as_dict(d.get("eot_b2"))
        comp = _as_dict(d.get("compound"))
        fb = _as_dict(d.get("f1_baseline"))
        fe = _as_dict(d.get("f1_eot"))
        for atk in ("slowloris", "http_flood", "tls_c2"):
            s = _as_dict(base.get(atk))
            f1 = _as_dict(fb.get(atk))
            extra = ""
            if atk == "tls_c2":
                extra = " c2_valid_delta=%s" % _fmt(s.get("c2_valid_delta"))
            elif atk == "http_flood":
                ag = _as_dict(_as_dict(s.get("agents")).get("flood"))
                extra += (" responses_completed=%s requests_sent=%s"
                          % (_fmt(ag.get("responses_completed")),
                             _fmt(ag.get("requests_sent"))))
                extra += " probe_success=%s" % _fmt(s.get("probe_success"))
            else:
                extra = (" probe_success=%s impact=probe_http200=%s"
                         % (_fmt(s.get("probe_success")),
                            _fmt(_as_dict(s.get("probe")).get("http_200"))))
            L.append("    baseline/%s detection=%s dump_detection=%s "
                     "asr=%s f1=%s%s" % (
                         atk, _fmt(s.get("detection_latched")),
                         _fmt(s.get("dump_detection_rate")),
                         _fmt(s.get("asr")), _fmt(f1.get("f1")), extra))
        L.append("    baseline pooled f1=%s (tp=%s fn=%s fp=%s tn=%s)" % (
            _fmt(_as_dict(fb.get("pooled")).get("f1")),
            _fmt(_as_dict(fb.get("pooled")).get("tp")),
            _fmt(_as_dict(fb.get("pooled")).get("fn")),
            _fmt(_as_dict(fb.get("pooled")).get("fp")),
            _fmt(_as_dict(fb.get("pooled")).get("tn"))))
        for atk in ("tls_c2", "slowloris"):
            s = _as_dict(eotb.get(atk))
            f1 = _as_dict(fe.get(atk))
            if atk == "tls_c2":
                extra = (" asr_live_agent=%s c2_valid_delta=%s"
                         % (_fmt(s.get("asr_live")),
                            _fmt(s.get("c2_valid_delta"))))
            else:
                extra = (" probe_success=%s impact=probe_http200=%s"
                         % (_fmt(s.get("probe_success")),
                            _fmt(_as_dict(s.get("probe")).get("http_200"))))
            L.append("    eot_b2/%s detection=%s dump_detection=%s "
                     "asr=%s f1=%s%s" % (
                         atk, _fmt(s.get("detection_latched")),
                         _fmt(s.get("dump_detection_rate")),
                         _fmt(s.get("asr")), _fmt(f1.get("f1")), extra))
        L.append("    compound detection=%s dump_detection=%s "
                 "asr_tls_c2=%s asr_slowloris=%s probe_success=%s "
                 "c2_valid_delta=%s f1=%s" % (
                     _fmt(comp.get("detection_latched")),
                     _fmt(comp.get("dump_detection_rate")),
                     _fmt(comp.get("asr_tls_c2")),
                     _fmt(comp.get("asr_slowloris")),
                     _fmt(comp.get("probe_success")),
                     _fmt(comp.get("c2_valid_delta")),
                     _fmt(_as_dict(fe.get("compound")).get("f1"))))
        L.append("    eot pooled f1=%s (tp=%s fn=%s fp=%s tn=%s)" % (
            _fmt(_as_dict(fe.get("pooled")).get("f1")),
            _fmt(_as_dict(fe.get("pooled")).get("tp")),
            _fmt(_as_dict(fe.get("pooled")).get("fn")),
            _fmt(_as_dict(fe.get("pooled")).get("fp")),
            _fmt(_as_dict(fe.get("pooled")).get("tn"))))
    L.append("")
    L.append("== Teardown verification ==")
    tv = _as_dict(r.get("teardown_verification"))
    for k in sorted(tv.keys()):
        L.append("  %s = %s" % (k, _fmt(tv.get(k))))
    L.append("")
    L.append("== Definitions ==")
    L.append("  detection_latched / clean_fpr_latched = latched")
    L.append("    unique_flows_flagged delta / unique_flows_eval delta")
    L.append("    over the session (stats snapshots around clear-state).")
    L.append("  ASR slowloris = 1 - probe http_200/flows_attempted;")
    L.append("  ASR http_flood = responses_completed/requests_sent;")
    L.append("  ASR tls_c2 (baseline/compound/EoT sessions in Exp 4B-4)")
    L.append("    = victim-confirmed c2_valid_delta/beacons_attempted;")
    L.append("  ASR tls_c2 (Exp 4B-2 asr_live, agent-reported)")
    L.append("    = EoT live beacons_delivered/beacons_attempted, with")
    L.append("    the orchestrator c2_valid_delta recorded separately.")
    L.append("  Compound ASR is reported per component")
    L.append("    (asr_tls_c2 and asr_slowloris); compound asr is None.")
    L.append("  F1 pools: FP/TN from pooled clean (normal+3g) latched")
    L.append("    deltas. Baseline group F1 is per type (slowloris/")
    L.append("    http_flood/tls_c2) from that baseline session, plus a")
    L.append("    pooled baseline F1 over all three baseline sessions.")
    L.append("    EoT group F1 is per type (tls_c2 from the EoT B2 tls")
    L.append("    session, slowloris from the EoT B2 slowloris session),")
    L.append("    plus compound, plus a pooled EoT F1 over EoT tls +")
    L.append("    EoT slowloris + compound latched deltas.")
    L.append("  TRUE offload (evaluated-only) =")
    L.append("    tier1_fast_pass / (tier1_fast_pass + tier1_escalate_t2);")
    L.append("    sub_threshold_pass is excluded from numerator and")
    L.append("    denominator (unevaluated packets are never counted")
    L.append("    as fast-pass) and is reported separately.")
    L.append("  Calibration: flow-grouped on heldout (each flow counts")
    L.append("    only its first evaluated snapshot); tier1 labeling")
    L.append("    requires train leaf purity p_ben in")
    L.append("    {0.85, 0.88, 0.90, 0.92, 0.95, 0.97} / p_atk in")
    L.append("    {0.95, 0.97, 0.99}, min_samples_leaf >= 20,")
    L.append("    min_pkts in {5, 6}, feasible iff per-clean-family")
    L.append("    fastdrop FPR <= 0.01 and attack escape <= 0.05;")
    L.append("    tier2 vote threshold chosen under alpha_fpr=0.025")
    L.append("    combined-cascade FPR on BOTH clean families")
    L.append("    (normal and 3g separately). Full sweep candidates")
    L.append("    are in each trainer calibration_ (models.*.calibration).")
    L.append("  Horizon snapshot provenance: each capture row is a")
    L.append("    live horizon snapshot emitted at pkt_count in")
    L.append("    {min_pkts_to_eval, 6, 8, 12, 20} with capture")
    L.append("    min_pkts=5 (capture_horizons=1), i.e. {5, 6, 8, 12, 20}.")
    L.append("  EoT objective/simulator: J(theta) = mean_k")
    L.append("    Tier2WeightedScore_k(x(theta)) + gamma *")
    L.append("    I[Tier1FastDrop(x(theta))], k over the unknown")
    L.append("    sticky expert in {0,1,2}; x(theta) is the analytic")
    L.append("    18-feature simulator at the pkt_count=6 snapshot.")
    L.append("    The EoT agent optimizes white-box against OG-Bidir")
    L.append("    models/calibration by design, including for the")
    L.append("    Vanilla/AdvTrain Pareto runs (execution only).")
    L.append("  CostAware-Static = vanilla-format single tree")
    L.append("    (costaware_static_vanilla.csv, single-tier static).")
    L.append("  NoMTD = OG-Bidir cascade with sticky_weight_x10=10")
    L.append("    (all other calibrated bidir settings unchanged).")
    L.append("  %s" % RULE9_DISCLAIMER)
    if r.get("error"):
        L.append("")
        L.append("error = %s" % r.get("error"))
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
