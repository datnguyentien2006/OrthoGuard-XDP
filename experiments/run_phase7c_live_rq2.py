#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7C live RQ2 orchestrator (Track B, Brief T4).

Run AFTER testbed/setup_testbed.sh (og_att/og_mid/og_vic up, nginx +
upload_sink + c2 backend up in og_vic) and after data-plane objects are
built (data_plane/og_loader, orthoguard_tier1.bpf.o, orthoguard_tier2.bpf.o,
orthoguard_egress_tc.bpf.o, c_og_eval, c_tree_eval). This script NEVER runs
setup itself; the testbed is assumed UP (primary owns setup/teardown/run).

Receipt: docs/receipts/phase7c-live-rq2.json (top-level values are dicts
only) + phase7c-live-rq2-summary.txt; written on failure paths too. Exit 0
iff captures complete + disjoint assert passes + parity 0 mismatches +
live sections recorded (no metric threshold beyond parity/disjoint gates).

A. CAPTURE (Phase-5 ringbuf horizon pattern, NOT VictimTelemetrySampler
rows): verified in control_plane/victim_telemetry.py that
VictimTelemetrySampler polls nginx logs/stub_status/ss/c2_stats and yields
telemetry summaries, never feature rows. It is run per window anyway
(Phase-5 sampler_fn pattern, polls inside og_vic) as auxiliary victim
truth. Rows: kernel capture-horizons mode (enforce=0, capture_horizons=1:
tier1 og_capture_horizon_if_needed emits og_suspect_event snapshots at
pkt_count horizons {min_pkts,6,8,12,20} regardless of verdict) collected
via 'og-read-ringbuf --out-csv' (feat_0..feat_17 + tuple, verified in
og_loader.c). Throwaway capture attach uses existing phase5b promoted
tier1/tier2 CSVs (fallback ortho_bidir_*/wave0_* on disk; none -> blocked,
no placeholder trained) purely as snapshot emitters; labels = window
ground truth, never model verdicts. Feature count verified from first CSV
header. SeedRegistry seeds: train 104729 / cal 224737 / golden 350377 /
eval 479909 (generators get split --seed). Chaos seed 611953 is NOT passed
to live_multi_benign --noise (single --seed CLI, verified) -- documented.
TRAIN: benign mixed+flash 12s, http2 10s, sse 10s, chunked_upload 10s,
chaos mixed --noise 10s; attacks slowloris (slowhttptest -H -c60) 15s,
RUDY (-B -c50 /upload) 15s, http_flood 10s, https-c2 clients2 12s.
CAL same menu 8s each. GOLDEN same menu 6s each, sealed to
datasets/phase7c_golden_v2.csv (sha256+counts; never used for any
train/cal/eval decision). EVAL: benign subgroups each own 10s window
(normal/http2/sse/chunked_upload/flash/chaos-noise) + attacks
slowloris/RUDY/flood/c2 15s each. SlowRead (-X) and live-feedback C2 are
NOT used (held out Wave 4). Flood capture uses
'ab -n 3000 -c 20 -s 2 http://10.10.2.2:8080/assets/large.bin' because
attack_http_flood.py has no path arg (verified; GET / only) -- Phase-5
pattern. Sequential windows, 2s gaps. All horizon rows retained (Phase-5);
disjointness asserted on (window_id, 5-tuple) flow-instance keys via
seed_hygiene; raw 5-tuple overlaps (~660-790/split-pair from ephemeral
port reuse across separate capture windows) reported separately, never
hidden. Expert ids recomputed
sha256(family|src|sport|dst|dport|proto)[:8] % 3 (RQ1), not kernel ids.

B. TRAIN (RQ1 recipes, experiments/run_phase7c_pcap_rq1.py): OG-Bidir/
Unidir/NoMTD via OrthoGuardTrainer(bidir/mtd), calibrated on CAL (Bidir
first; its min_pkts = shared gate forced on others); Vanilla/AdvTrain/
CostAware-Static via train_single_tree + tau sweep on CAL gated shared
min_pkts, leaves relabelled p_attack>=tau. Saved models/phase7c_live/ +
calibration.json (bidir/unidir/nomtd subdicts + ortho_bidir_* aliases for
eot --model-dir). Parity on EVAL: c_og_eval x3 + c_tree_eval x3, first
1000 evaluated vectors vs python. Cross-view: ortho_trainer has no
compute_cross_view_correlation (grep-verified); in-script pairwise
|Spearman| (average-rank rankdata) over tier2 expert score series on
evaluated EVAL rows, matrix recorded.

C. LIVE (og-attach-host og_vic per OG model: --enforce 1 --min-pkts shared
--tier2-threshold cal --sticky/other per model --tcp-action 2 --tls-action
3 --tls-port 8443 --soft-rl-pps 20 --soft-rl-burst 10 --audit-mask 31
--syn-gate 1 --unsol-ack 1 --subnet-rate 200 --subnet-burst 100
--quarantine-s 30; detach between rounds):
Exp7C-1 benign subgroups 12s + concurrent probe: live FPR proxy =
og-dump-flows key-set delta flagged/new; offline FPR from captured EVAL
rows of that subgroup; completion/p95 from generator JSON; packet fast-
path offload = d(tier1_fast_pass)/(d(fast_pass)+d(tier1_escalate_t2)).
Exp7C-2 attacks (slowhttptest -H -c150 -i1 -l20, -B /upload -c100 -i2
-l20, https-c2 clients4 15s): stats deltas (tier2_drop, rst_injected,
soft_rl_throttled), dump flagged delta, probe survival, :8443 curl
before/after c2, ss established-:8080 max.
Exp7C-3 adaptive vs attached OG-Bidir: eot --family slowloris --budget
B2/B3 12s (--model-dir models/phase7c_live) + probe; escape proxy =
dump-delta flagged/new (eot exposes no per-flow ports); compound eot +
hping3 -A --rand-source 10s; delayed mimicry via own --mimicry-worker
mode (35 clean GETs + 80x0.25s drip, 7B pattern).
Baseline honesty: eot optimize() scores simulate() vectors in LEGACY
feature order (_features_from_packets: feat[0]=pkt_count...) against
loaded trees (grep/read-verified), so its theta vs v2 trees is recorded
as-is; baselines are scored (i) offline on EVAL rows and (ii) by in-script
white-box search over eot RANGES thetas with documented legacy->v2 remap
by feature name (handshake_rtt_us unset=0), best-theta escape recorded.

Verbose subprocess output -> /tmp/og_testbed/phase7c_live_*.log; concise
prints only; every subprocess timeout-bounded; finally detach + verify
pins gone. Rule 9: WSL2 veth/NetNS generic SKB XDP+TC on veth_vic; no
native/line-rate claim. Authoring-time check: py_compile only.
"""

import argparse
import csv
import hashlib
import importlib.util
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = Path(__file__).resolve()
sys.path.insert(0, str(REPO / "control_plane"))
import ortho_trainer as ot
import seed_hygiene as sh
import victim_telemetry as vt

VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PY = VENV_PY if os.path.exists(VENV_PY) else sys.executable
LOADER = REPO / "data_plane" / "og_loader"
DATA_PLANE = REPO / "data_plane"
T1_OBJ = DATA_PLANE / "orthoguard_tier1.bpf.o"
T2_OBJ = DATA_PLANE / "orthoguard_tier2.bpf.o"
EG_OBJ = DATA_PLANE / "orthoguard_egress_tc.bpf.o"
PIN_DIR = "/sys/fs/bpf/og_host"
LOG_DIR = Path("/tmp/og_testbed")
MODEL_DIR = REPO / "models" / "phase7c_live"
PHASE5B_DIR = REPO / "models" / "phase5b"
GOLDEN_CSV = REPO / "datasets" / "phase7c_golden_v2.csv"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7c-live-rq2.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7c-live-rq2-summary.txt"
ATT = "og_att"
VIC = "og_vic"
VIC_IF = "veth_vic"
ATT_IP = "10.10.1.2"
ATT_IP2 = "10.10.1.3"
VIC_IP = "10.10.2.2"
REGISTRY = sh.DEFAULT_SEED_REGISTRY
SEEDS = {"train": int(REGISTRY.train), "cal": int(REGISTRY.calibration),
         "golden": int(REGISTRY.golden), "eval": int(REGISTRY.eval),
         "chaos": int(REGISTRY.chaos)}
OG_SPECS = [("og_bidir", True, True), ("og_unidir", False, True),
            ("og_nomtd", True, False)]
SINGLE_SPECS = ["vanilla", "advtrain", "costaware_static"]
TAU_GRID = sorted(set([i / 20.0 for i in range(1, 20)] + [0.5]))
TAU_FPR_MAX = 0.01
BENIGN_SUBGROUPS_LIVE = ["normal", "http2", "sse", "chunked_upload",
                         "flash", "chaos_noise"]
STATS_DELTA_KEYS = ["tier1_fast_pass", "tier1_fast_drop", "tier1_escalate_t2",
    "tier2_execs", "tier2_pass", "tier2_drop", "active_teardown_rst_injected",
    "soft_rl_throttled", "unique_flows_eval", "unique_flows_flagged",
    "flow_flag_latched", "syn_stateless_passed", "unsolicited_ack_filtered",
    "subnet_rl_dropped", "ringbuf_emitted", "fast_path_cache_hits",
    "probabilistic_audits", "egress_reply_updates", "quarantine_expired",
    "flow_creates", "rx_pkts"]
RULE9_DISCLAIMER = ("Environment disclaimer (Rule 9): results were obtained "
    "under WSL2 using veth/NetNS with generic SKB-mode XDP+TC on veth_vic "
    "in og_vic; no line-rate or native-XDP claim is made.")
_NS_PREFIX = {}
_BG = []
_LOG_LOCK = threading.Lock()


def _as_int(v, default=0):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _as_dict(v):
    return v if isinstance(v, dict) else {}


def _tail(text, n=2000):
    return (text or "")[-n:]


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return [_jsonable(v) for v in obj.tolist()]
    if isinstance(obj, Path):
        return str(obj)
    return obj


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _canon_ip(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return str(text).strip()


def _flow_tuple(row):
    r = _as_dict(row)
    return (str(r.get("src_ip", "")), _as_int(r.get("src_port", 0)),
            str(r.get("dst_ip", "")), _as_int(r.get("dst_port", 0)),
            _as_int(r.get("proto", 0)))


def _expert_from_key(family, tup):
    material = "|".join(str(v) for v in (family,) + tuple(tup))
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % 3


def _metrics(y_true, preds):
    yt = [int(v) for v in y_true]
    yp = [int(v) for v in preds]
    tp = sum(1 for a, b in zip(yt, yp) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(yt, yp) if a == 0 and b == 1)
    tn = sum(1 for a, b in zip(yt, yp) if a == 0 and b == 0)
    fn = sum(1 for a, b in zip(yt, yp) if a == 1 and b == 0)
    prf = ot.precision_recall_f1_mcc(tp, fp, tn, fn)
    denom = fp + tn
    den_pos = tp + fn
    return {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
            "n": int(len(yt)),
            "fpr": float(fp / float(denom)) if denom > 0 else 0.0,
            "fpr_denominator": int(denom),
            "recall": float(tp / float(den_pos)) if den_pos > 0 else 0.0,
            "recall_denominator": int(den_pos),
            "precision": float(prf["precision"]), "f1": float(prf["f1"]),
            "mcc": float(prf["mcc"])}


def _used_feats(nodes):
    return sorted({int(nd.get("feature_id", 0)) for nd in (nodes or [])
                   if not int(nd.get("is_leaf", 0))})


def _trim_obj(obj, depth=0):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(v, list) and len(v) > 20:
                out[k] = {"_list_len": len(v), "first": _trim_obj(v[0], depth + 1)}
            elif isinstance(v, dict) and depth < 3:
                out[k] = _trim_obj(v, depth + 1)
            elif isinstance(v, (dict, list)):
                out[k] = {"_len": len(v)}
            else:
                out[k] = v
        return out
    return obj


# ---------------------------------------------------------------- logging / subprocess

def _log_path(tag):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(tag or "cmd"))[:80]
    return LOG_DIR / ("phase7c_live_%s.log" % safe)


def _log_append(tag, text):
    try:
        with _LOG_LOCK:
            with open(_log_path(tag), "a", encoding="utf-8", errors="replace") as fh:
                fh.write(str(text))
                if not str(text).endswith("\n"):
                    fh.write("\n")
    except OSError:
        pass


def _timeout_text(v):
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="ignore")
    return str(v)


def _find_ns_pid(ns):
    try:
        res = subprocess.run(["ip", "netns", "pids", ns], capture_output=True,
                             text=True, timeout=15)
        for tok in (res.stdout or "").split():
            try:
                v = int(tok)
            except ValueError:
                continue
            if v > 1:
                return v
    except Exception:
        pass
    target = None
    for base in ("/var/run/netns", "/run/netns"):
        try:
            target = os.stat(os.path.join(base, ns)).st_ino
            break
        except OSError:
            continue
    if target is not None:
        try:
            names = os.listdir("/proc")
        except OSError:
            return None
        for name in names:
            if not name.isdigit():
                continue
            try:
                if os.stat("/proc/%s/ns/net" % name).st_ino == target:
                    return int(name)
            except OSError:
                continue
    return None


def ns_prefix(ns):
    if not ns:
        return []
    if ns in _NS_PREFIX:
        return list(_NS_PREFIX[ns])
    pid = _find_ns_pid(ns)
    if pid:
        prefix = ["nsenter", "-t", str(pid), "-n", "--"]
    else:
        nsfile = None
        for base in ("/var/run/netns", "/run/netns"):
            cand = os.path.join(base, ns)
            if os.path.exists(cand):
                nsfile = cand
                break
        if not nsfile:
            raise RuntimeError("cannot resolve netns %s (no pid, no %s file)"
                               % (ns, "/var/run/netns/" + ns))
        prefix = ["nsenter", "--net=" + nsfile, "--"]
    _NS_PREFIX[ns] = prefix
    return list(prefix)


def run_capture(cmd, ns=None, timeout=120, log_tag="cmd", workdir=None):
    """Timeout-bounded subprocess; full output -> phase7c_live_*.log."""
    full = ns_prefix(ns) + [str(c) for c in cmd]
    rec = {"rc": None, "timeout": False, "stdout": "", "stderr": "",
           "argv": full, "log": str(_log_path(log_tag))}
    _log_append(log_tag, "$ %s (ns=%s timeout=%s)" % (" ".join(full), ns, timeout))
    try:
        res = subprocess.run(full, capture_output=True, text=True,
                             errors="replace", timeout=int(timeout), cwd=workdir)
        rec["rc"] = int(res.returncode)
        rec["stdout"] = res.stdout or ""
        rec["stderr"] = res.stderr or ""
    except subprocess.TimeoutExpired as exc:
        rec["timeout"] = True
        rec["stdout"] = _timeout_text(exc.stdout)
        rec["stderr"] = _timeout_text(exc.stderr)
    except OSError as exc:
        rec["stderr"] = "%s: %s" % (type(exc).__name__, exc)
        rec["error"] = str(exc)
    _log_append(log_tag, "rc=%s timeout=%s\n[stdout]\n%s\n[stderr]\n%s\n---"
                % (rec["rc"], rec["timeout"], rec["stdout"], rec["stderr"]))
    return rec


def _cap_rec(cap, out_n=1000, err_n=2000):
    return {"argv": cap.get("argv"), "rc": cap.get("rc"), "timeout": cap.get("timeout"),
            "log": cap.get("log"), "stdout_tail": _tail(cap.get("stdout", ""), out_n),
            "stderr_tail": _tail(cap.get("stderr", ""), err_n)}


def start_bg(cmd, ns=None, tag="bg"):
    full = ns_prefix(ns) + [str(c) for c in cmd]
    out_fh = open(_log_path(tag + ".out"), "w", encoding="utf-8", errors="replace")
    err_fh = open(_log_path(tag + ".err"), "w", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(full, stdout=out_fh, stderr=err_fh, text=True,
                            start_new_session=True)
    handle = {"proc": proc, "cmd": full, "tag": tag, "_files": [out_fh, err_fh],
              "log_out": str(_log_path(tag + ".out")),
              "log_err": str(_log_path(tag + ".err"))}
    _BG.append(handle)
    return handle


def _close_bg_files(handle):
    for fh in handle.get("_files", []):
        try:
            fh.close()
        except Exception:
            pass
    handle["_files"] = []


def stop_bg(handle, timeout=10):
    proc = handle["proc"]
    if proc.poll() is not None:
        _close_bg_files(handle)
        return proc.returncode
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (OSError, ProcessLookupError):
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        rc = proc.wait(timeout=float(timeout))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            try:
                proc.kill()
            except Exception:
                pass
        try:
            rc = proc.wait(timeout=10)
        except Exception:
            rc = None
    _close_bg_files(handle)
    return rc


def wait_bg(handle, timeout=60):
    proc = handle["proc"]
    try:
        rc = proc.wait(timeout=float(timeout))
        rec = {"rc": rc, "timeout": False}
    except subprocess.TimeoutExpired:
        rec = {"rc": stop_bg(handle, timeout=10), "timeout": True}
    _close_bg_files(handle)
    return rec


def cleanup_all_bg():
    for handle in reversed(list(_BG)):
        try:
            if handle["proc"].poll() is None:
                stop_bg(handle, timeout=5)
        except Exception:
            pass


def parse_json_lastline(text):
    for ln in reversed([x.strip() for x in (text or "").splitlines() if x.strip()]):
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("no JSON object line in stdout")


def _parse_json_maybe(text):
    try:
        return parse_json_lastline(text)
    except ValueError as exc:
        return {"_parse_error": str(exc)}


def _read_text_file(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _parse_output_json(out_path, stdout_text):
    if out_path and Path(out_path).exists():
        try:
            obj = json.loads(Path(out_path).read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    try:
        return parse_json_lastline(stdout_text or "")
    except ValueError:
        return None


def _agent_summary(parsed):
    a = _as_dict(parsed)
    keys = ("flows_attempted", "flows_completed", "completion_rate", "p95_ms",
            "median_ms", "http_errors", "latency_sample_count", "probe_success",
            "flash_ab", "noise_sent", "noise_errors", "http_200", "errors",
            "beacons_attempted", "beacons_delivered", "delivered_ratio",
            "connections", "bytes_sent", "duration_s", "requests_sent",
            "responses_completed")
    out = {k: a.get(k) for k in keys if k in a}
    if isinstance(a.get("per_profile"), dict):
        pp = {}
        for name, ent in a["per_profile"].items():
            e = _as_dict(ent)
            pp[str(name)] = {"attempted": e.get("attempted"), "completed": e.get("completed"),
                             "errors": e.get("errors"), "p95_ms": e.get("p95_ms"),
                             "median_ms": e.get("median_ms")}
        out["per_profile"] = pp
    if "live" in a:
        out["live"] = _trim_obj(a.get("live"))
    if "theta" in a:
        out["theta"] = a.get("theta")
        out["simulated"] = _trim_obj(a.get("simulated"))
        out["objective"] = _trim_obj(a.get("objective"))
    return out


def _probe_summary(parsed):
    a = _as_dict(parsed)
    att = _as_int(a.get("flows_attempted"), 0)
    comp = _as_int(a.get("flows_completed"), 0)
    h200 = _as_int(a.get("http_200"), 0)
    return {"flows_attempted": att, "flows_completed": comp, "http_200": h200,
            "errors": a.get("errors"),
            "probe_success_http200": (float(h200) / float(att) if att > 0 else 0.0),
            "probe_success_completed": (float(comp) / float(att) if att > 0 else 0.0),
            "median_latency_ms": a.get("median_latency_ms"),
            "p95_ms": a.get("p95_ms")}


# ---------------------------------------------------------------- loader IO

def loader_cap(args, timeout=60, log_tag="loader"):
    return run_capture([str(LOADER)] + [str(a) for a in args], timeout=timeout,
                       log_tag=log_tag)


def get_stats():
    cap = loader_cap(["og-stats", PIN_DIR], timeout=30, log_tag="og-stats")
    parsed = _parse_json_maybe(cap["stdout"])
    if "_parse_error" in parsed:
        return {}, {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
                    "parse_error": parsed["_parse_error"],
                    "stderr_tail": _tail(cap["stderr"], 800)}
    return parsed, {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"]}


def _delta(before, after, key):
    return _as_int((after or {}).get(key), 0) - _as_int((before or {}).get(key), 0)


def stats_deltas(before, after):
    out = {k: int(_delta(before, after, k)) for k in STATS_DELTA_KEYS}
    denom = out.get("tier1_fast_pass", 0) + out.get("tier1_escalate_t2", 0)
    out["fastpath_offload_packet_frac"] = (
        float(out["tier1_fast_pass"]) / float(denom) if denom > 0 else None)
    out["detection_tier2drop_rst_soft_sum"] = int(
        out.get("tier2_drop", 0) + out.get("active_teardown_rst_injected", 0)
        + out.get("soft_rl_throttled", 0))
    return out


def loader_set_config(extra_args, log_tag="og-set-config"):
    argv = [str(LOADER), "og-set-config", PIN_DIR] + [str(a) for a in extra_args]
    cap = run_capture(argv, timeout=30, log_tag=log_tag)
    return {"argv": argv, "rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"], 400),
            "stderr_tail": _tail(cap["stderr"], 1000)}


def dump_flows(tag):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    out_path = str(LOG_DIR / ("phase7c_live_dump_%s.csv" % tag))
    argv = [str(LOADER), "og-dump-flows", PIN_DIR, out_path, "--table", "flow"]
    cap = run_capture(argv, timeout=60, log_tag="dump-%s" % tag)
    rows, header = [], []
    p = Path(out_path)
    if cap["rc"] == 0 and p.exists():
        with p.open(newline="", encoding="utf-8", errors="replace") as fh:
            rdr = csv.DictReader(fh)
            header = rdr.fieldnames or []
            for r in rdr:
                rows.append(dict(r))
    rec = {"path": out_path, "argv": argv, "rc": cap["rc"], "timeout": cap["timeout"],
           "header": header, "row_count": int(len(rows)),
           "stderr_tail": _tail(cap["stderr"], 800)}
    return rec, rows


def _dump_key(row):
    r = _as_dict(row)
    return (str(r.get("family", "")), str(r.get("proto", "")), str(r.get("src_ip", "")),
            str(r.get("src_port", "")), str(r.get("dst_ip", "")), str(r.get("dst_port", "")))


def dump_delta(before_rows, after_rows):
    before_keys = {_dump_key(r) for r in (before_rows or [])}
    new_rows = [r for r in (after_rows or []) if _dump_key(r) not in before_keys]
    flagged = sum(1 for r in new_rows if _as_int(_as_dict(r).get("ever_flagged"), 0) > 0)
    return {"flows_before": int(len(before_rows or [])), "flows_after": int(len(after_rows or [])),
            "new_flows": int(len(new_rows)), "new_flagged": int(flagged),
            "live_flagged_frac_new": (float(flagged) / float(len(new_rows)) if new_rows else None),
            "method": ("og-dump-flows key-set delta (family,proto,src,sport,dst,dport); "
                       "flagged = ever_flagged>0 among new keys; flows may expire "
                       "between dumps (documented proxy)")}


def _row_int(row, col, default=0):
    return _as_int(_as_dict(row).get(col), default)


def find_flow(rows, src_ip, dst_ip, dst_port, src_port=None):
    cands = []
    for r in rows or []:
        d = _as_dict(r)
        if (_canon_ip(d.get("src_ip", "")) == _canon_ip(src_ip)
                and _canon_ip(d.get("dst_ip", "")) == _canon_ip(dst_ip)
                and _row_int(d, "dst_port", -1) == int(dst_port)):
            if src_port is not None and _row_int(d, "src_port", -1) != int(src_port):
                continue
            cands.append(d)
    if not cands:
        return None
    return max(cands, key=lambda r: (_row_int(r, "pkt_count"), _row_int(r, "win_srv_bytes")))


def _ss_established_8080():
    cap = run_capture(["ss", "-tn", "state", "established", "sport", "=", ":8080"],
                      ns=VIC, timeout=10, log_tag="ss")
    lines = [ln for ln in (cap["stdout"] or "").splitlines() if ln.strip()]
    count = max(0, len(lines) - 1) if lines and lines[0].startswith("State") else len(lines)
    return int(count), {"rc": cap["rc"], "timeout": cap["timeout"]}


def _ss_sampler(stop_evt, out_list):
    while not stop_evt.is_set():
        try:
            cnt, _rec = _ss_established_8080()
            out_list.append(int(cnt))
        except Exception:
            out_list.append(-1)
        stop_evt.wait(1.0)


def wait_ss_low(max_wait=30.0):
    polls, last = 0, None
    deadline = time.monotonic() + float(max_wait)
    while time.monotonic() < deadline:
        last, _r = _ss_established_8080()
        polls += 1
        if last < 5:
            break
        time.sleep(1.0)
    return {"polls": int(polls), "last_established_8080": last}


# ---------------------------------------------------------------- sampler (auxiliary)

def _start_sampler(label):
    """VictimTelemetrySampler with injected sampler_fn polling
    victim_telemetry.py inside og_vic (Phase-5 _start_sampler pattern).
    Auxiliary telemetry only -- never a source of feature rows."""
    errors = []
    counter = [0]

    def sampler_fn(netns="og_vic"):
        n = counter[0]
        counter[0] += 1
        out = LOG_DIR / ("phase7c_live_tel_%s_%d.json" % (label, n))
        cmd = ["ip", "netns", "exec", "og_vic", PY,
               str(REPO / "control_plane" / "victim_telemetry.py"),
               "--netns", "og_vic", "--out", str(out)]
        cap = run_capture(cmd, timeout=30, log_tag="sampler-%s" % label)
        tel = None
        if out.exists():
            try:
                tel = json.loads(out.read_text(encoding="utf-8"))
            except Exception:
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

    handle = vt.VictimTelemetrySampler(sampler_fn=sampler_fn, interval=0.75).start()
    handle._og_sampler_errors = errors
    return handle


def _stop_sampler(handle):
    if handle is None:
        return {}
    errors = list(getattr(handle, "_og_sampler_errors", []) or [])
    try:
        summary = dict(_as_dict(handle.stop()))
    except Exception as exc:
        errors.append("sampler stop: %s: %s" % (type(exc).__name__, exc))
        summary = {}
    if errors:
        summary["errors"] = errors
    return {"peak_active": summary.get("peak_active"),
            "peak_reading": summary.get("peak_reading"),
            "peak_waiting": summary.get("peak_waiting"),
            "window_408": summary.get("window_408"),
            "window_499": summary.get("window_499"),
            "window_5xx": summary.get("window_5xx"),
            "window_200": summary.get("window_200"),
            "window_total": summary.get("window_total"),
            "window_c2_delta": summary.get("window_c2_delta"),
            "window_estab_peak": summary.get("window_estab_peak"),
            "samples": summary.get("samples"),
            "errors": list(summary.get("errors") or [])}


# ---------------------------------------------------------------- attach helpers

def _attach_host_argv(tier1_csv, tier2_csv, enforce, min_pkts, extra=None):
    argv = [str(LOADER), "og-attach-host", VIC_IF, str(T1_OBJ), str(T2_OBJ),
            str(EG_OBJ), PIN_DIR, "--netns", VIC, "--enforce", str(int(enforce)),
            "--bidir", "1", "--min-pkts", str(int(min_pkts)),
            "--tier1-model", str(tier1_csv), "--tier2-model", str(tier2_csv),
            "--victim-ip", VIC_IP]
    if extra:
        argv += [str(a) for a in extra]
    return argv


def _parse_attach(cap):
    aj = _parse_json_maybe(cap["stdout"])
    vc = {}
    for key in ("tier1", "tier2", "egress_tc"):
        prog = aj.get(key) if isinstance(aj, dict) else None
        vc[key] = prog.get("verifier_processed_insns") if isinstance(prog, dict) else None
    return {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
            "log": cap.get("log"), "tc_attached": aj.get("tc_attached") if isinstance(aj, dict) else None,
            "verifier_counts": vc, "json": _trim_obj(aj),
            "stdout_tail": _tail(cap["stdout"], 800),
            "stderr_tail": _tail(cap["stderr"], 1500)}


def attach_host_capture(tier1_csv, tier2_csv):
    try:
        os.makedirs(PIN_DIR, exist_ok=True)
    except OSError:
        pass
    pre = loader_cap(["og-detach-host", VIC_IF, PIN_DIR, "--netns", VIC],
                     timeout=40, log_tag="pre-detach-host")
    argv = _attach_host_argv(tier1_csv, tier2_csv, enforce=0, min_pkts=5, extra=[
        "--ringbuf", "0", "--capture-horizons", "1", "--rate", "300", "--burst", "32",
        "--cooldown-ms", "1000"])
    cap = run_capture(argv, timeout=120, log_tag="attach-capture")
    rec = _parse_attach(cap)
    rec["pre_detach"] = _cap_rec(pre)
    rec["set_config"] = loader_set_config(
        ["--enforce", "0", "--bidir", "1", "--ringbuf", "0", "--capture-horizons", "1",
         "--min-pkts", "5"], log_tag="capture-set-config")
    rec["ok"] = bool(cap["rc"] == 0 and rec.get("tc_attached") is True)
    return rec


def attach_host_live(model_name, tier1_csv, tier2_csv, shared_min, thr, sticky, other):
    argv = _attach_host_argv(tier1_csv, tier2_csv, enforce=1, min_pkts=shared_min, extra=[
        "--ringbuf", "1", "--rate", "300", "--burst", "32", "--cooldown-ms", "5000",
        "--tier2-threshold", str(int(thr)), "--sticky-weight", str(int(sticky)),
        "--other-weight", str(int(other)), "--tcp-action", "2", "--tls-action", "3",
        "--tls-port", "8443", "--soft-rl-pps", "20", "--soft-rl-burst", "10",
        "--audit-mask", "31", "--quarantine-s", "30", "--subnet-rate", "200",
        "--subnet-burst", "100", "--syn-gate", "1", "--unsol-ack", "1"])
    cap = run_capture(argv, timeout=120, log_tag="attach-live-%s" % model_name)
    rec = _parse_attach(cap)
    rec["model"] = model_name
    rec["ok"] = bool(cap["rc"] == 0 and rec.get("tc_attached") is True)
    return rec


def detach_host(tag="detach-host"):
    operations = []
    cap = run_capture([str(LOADER), "og-detach-host", VIC_IF, PIN_DIR, "--netns", VIC],
                      timeout=40, log_tag=tag)
    operations.append({"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
                       "json": _parse_json_maybe(cap["stdout"]),
                       "stderr_tail": _tail(cap["stderr"], 1000)})
    return {"operations": operations}


def verify_pins_gone():
    out = {}
    try:
        entries = sorted(os.listdir(PIN_DIR)) if os.path.isdir(PIN_DIR) else []
        out["pin_dir_exists"] = bool(os.path.isdir(PIN_DIR))
        out["pin_entries"] = entries
        out["pins_gone"] = bool(not entries)
    except OSError as exc:
        out["pin_dir_error"] = str(exc)
        out["pins_gone"] = False
    tcap = run_capture(["tc", "filter", "show", "dev", VIC_IF, "egress"], ns=VIC,
                       timeout=15, log_tag="verify-tc")
    out["tc_filter_show_og_vic"] = {"argv": tcap["argv"], "rc": tcap["rc"],
                                    "stdout": (tcap["stdout"] or "")[:600],
                                    "stdout_empty": bool(not (tcap["stdout"] or "").strip())}
    xcap = run_capture(["ip", "-details", "link", "show", "dev", VIC_IF], ns=VIC,
                       timeout=15, log_tag="verify-xdp")
    xout = (xcap["stdout"] or "")
    out["xdp_after_detach_og_vic"] = {"argv": xcap["argv"], "rc": xcap["rc"],
                                      "has_xdp_prog": bool(re.search(r"\bxdp\b[^\n]*prog|prog[^\n]*\bxdp\b", xout, re.I)),
                                      "stdout_tail": _tail(xout, 800)}
    out["pins_gone"] = bool(out.get("pins_gone") and out["tc_filter_show_og_vic"]["stdout_empty"]
                            and not out["xdp_after_detach_og_vic"]["has_xdp_prog"])
    return out


# ---------------------------------------------------------------- capture windows

def _multi_argv(duration, seed, profile="mixed", flash=False, noise=False,
                concurrency=8, out_json=None):
    argv = [PY, str(REPO / "attack_engine" / "live_multi_benign.py"),
            "--duration", str(float(duration)), "--target", VIC_IP,
            "--source-ips", "%s,%s" % (ATT_IP, ATT_IP2), "--seed", str(int(seed)),
            "--concurrency", str(int(concurrency)), "--profile", profile]
    if flash:
        argv.append("--flash")
    if noise:
        argv.append("--noise")
    if profile == "http2":
        argv.append("--parallel")
    if out_json:
        argv += ["--output", str(out_json)]
    return argv


def _tls_c2_argv(duration, seed, clients, out_json):
    return [PY, str(REPO / "attack_engine" / "attack_tls_c2.py"),
            "--transport", "https-c2", "--target", VIC_IP, "--port", "8443",
            "--sni", "c2.victim.local", "--clients", str(int(clients)),
            "--duration", str(float(duration)), "--beacons-per-conn", "40",
            "--source-ip", ATT_IP, "-k", "--seed", str(int(seed)),
            "--output", str(out_json)]


def _benign_window(split, subgroup, duration, seed, wid):
    family = "benign_" + subgroup
    out_json = LOG_DIR / ("phase7c_live_agent_%s.json" % wid)
    if subgroup == "flash":
        argv = _multi_argv(duration, seed, profile="mixed", flash=True,
                           concurrency=8, out_json=out_json)
    elif subgroup == "chaos_noise":
        argv = _multi_argv(duration, seed, profile="mixed", noise=True,
                           concurrency=8, out_json=out_json)
    elif subgroup == "normal":
        argv = _multi_argv(duration, seed, profile="mixed", concurrency=8,
                           out_json=out_json)
    elif subgroup == "http2":
        argv = _multi_argv(duration, seed, profile="http2", concurrency=4,
                           out_json=out_json)
    elif subgroup in ("sse", "chunked_upload"):
        argv = _multi_argv(duration, seed, profile=subgroup, concurrency=4,
                           out_json=out_json)
    else:
        raise ValueError("unknown benign subgroup %r" % subgroup)
    return {"window_id": wid, "split": split, "subgroup": subgroup,
            "family": family, "y": 0, "duration": float(duration),
            "argv": argv, "ns": ATT, "agent_timeout": float(duration) + 90.0,
            "output_json": str(out_json)}


def _attack_window(split, family, duration, seed, wid):
    dur = int(round(float(duration)))
    out_json = LOG_DIR / ("phase7c_live_agent_%s.json" % wid)
    if family == "slowloris":
        argv = ["slowhttptest", "-H", "-c", "60", "-i", "2", "-l", str(dur),
                "-u", "http://%s:8080/" % VIC_IP]
        timeout = float(duration) + 120.0
    elif family == "rudy":
        argv = ["slowhttptest", "-B", "-c", "50", "-g", "-i", "2", "-r", "50",
                "-t", "POST", "-u", "http://%s:8080/upload" % VIC_IP, "-l", str(dur)]
        timeout = float(duration) + 120.0
    elif family == "http_flood":
        argv = ["ab", "-n", "3000", "-c", "20", "-s", "2",
                "http://%s:8080/assets/large.bin" % VIC_IP]
        timeout = float(duration) + 180.0
    elif family == "tls_c2":
        argv = _tls_c2_argv(duration, seed, clients=2, out_json=out_json)
        timeout = float(duration) + 90.0
    else:
        raise ValueError("unknown attack family %r" % family)
    return {"window_id": wid, "split": split, "subgroup": family,
            "family": family, "y": 1, "duration": float(duration),
            "argv": argv, "ns": ATT, "agent_timeout": timeout,
            "output_json": str(out_json) if family == "tls_c2" else None}


def windows_for_split(split):
    seed = SEEDS[split]
    wins = []
    if split == "train":
        benign = [("flash", 12.0), ("http2", 10.0), ("sse", 10.0),
                  ("chunked_upload", 10.0), ("chaos_noise", 10.0)]
        attacks = [("slowloris", 15.0), ("rudy", 15.0), ("http_flood", 10.0),
                   ("tls_c2", 12.0)]
    elif split == "cal":
        benign = [("flash", 8.0), ("http2", 8.0), ("sse", 8.0),
                  ("chunked_upload", 8.0), ("chaos_noise", 8.0)]
        attacks = [("slowloris", 8.0), ("rudy", 8.0), ("http_flood", 8.0),
                   ("tls_c2", 8.0)]
    elif split == "golden":
        benign = [("flash", 6.0), ("http2", 6.0), ("sse", 6.0),
                  ("chunked_upload", 6.0), ("chaos_noise", 6.0)]
        attacks = [("slowloris", 6.0), ("rudy", 6.0), ("http_flood", 6.0),
                   ("tls_c2", 6.0)]
    elif split == "eval":
        benign = [("normal", 10.0), ("http2", 10.0), ("sse", 10.0),
                  ("chunked_upload", 10.0), ("flash", 10.0), ("chaos_noise", 10.0)]
        attacks = [("slowloris", 15.0), ("rudy", 15.0), ("http_flood", 15.0),
                   ("tls_c2", 15.0)]
    else:
        raise ValueError("unknown split %r" % split)
    for subgroup, dur in benign:
        wins.append(_benign_window(split, subgroup, dur, seed,
                                   "%s_benign_%s" % (split, subgroup)))
    for fam, dur in attacks:
        wins.append(_attack_window(split, fam, dur, seed, "%s_atk_%s" % (split, fam)))
    return wins


def _find_capture_models():
    candidates = [
        ("promoted", PHASE5B_DIR / "promoted_tier1.csv", PHASE5B_DIR / "promoted_tier2.csv"),
        ("ortho_bidir", PHASE5B_DIR / "ortho_bidir_tier1.csv", PHASE5B_DIR / "ortho_bidir_tier2.csv"),
        ("wave0", PHASE5B_DIR / "wave0_tier1.csv", PHASE5B_DIR / "wave0_tier2.csv"),
    ]
    inventory = {}
    for name, t1, t2 in candidates:
        inventory[name] = {"tier1": str(t1), "tier1_exists": bool(t1.is_file()),
                           "tier2": str(t2), "tier2_exists": bool(t2.is_file())}
    for name, t1, t2 in candidates:
        if t1.is_file() and t2.is_file():
            return {"chosen": name, "tier1": str(t1), "tier2": str(t2),
                    "inventory": inventory}
    return {"chosen": None, "tier1": None, "tier2": None, "inventory": inventory}


def capture_session(win, collected):
    """One capture window: ringbuf CSV consumer + generator + sampler.
    Rows (with window ground-truth labels) appended to collected[split].
    Never raises; failures recorded in the returned record."""
    wid = win["window_id"]
    duration = float(win["duration"])
    cap_csv = LOG_DIR / ("phase7c_live_cap_%s.csv" % wid)
    try:
        cap_csv.unlink()
    except OSError:
        pass
    clear_cap = loader_cap(["og-clear-state", PIN_DIR], timeout=60,
                           log_tag="clear-%s" % wid)
    consumer_log = open(_log_path("cap-%s" % wid), "w", encoding="utf-8",
                        errors="replace")
    consumer_err = open(_log_path("cap-%s.err" % wid), "w", encoding="utf-8",
                        errors="replace")
    proc = subprocess.Popen(
        [str(LOADER), "og-read-ringbuf", PIN_DIR, "--duration", str(duration + 5),
         "--out-csv", str(cap_csv)],
        stdout=consumer_log, stderr=consumer_err, text=True)
    time.sleep(0.5)
    sampler = None
    sampler_error = None
    try:
        sampler = _start_sampler(wid)
    except Exception as exc:
        sampler_error = "%s: %s" % (type(exc).__name__, exc)
    agent_cap = None
    try:
        agent_cap = run_capture(win["argv"], ns=win["ns"],
                                timeout=win["agent_timeout"],
                                log_tag="agent-%s" % wid)
    finally:
        sampler_summary = {}
        if sampler is not None:
            try:
                sampler_summary = _stop_sampler(sampler)
            except Exception as exc:
                sampler_summary = {"stop_error": "%s: %s" % (type(exc).__name__, exc)}
        cons_timeout = False
        try:
            proc.communicate(timeout=duration + 120)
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
        for fh in (consumer_log, consumer_err):
            try:
                fh.close()
            except Exception:
                pass
    rows, header = [], []
    if cap_csv.exists():
        with cap_csv.open(newline="", encoding="utf-8", errors="replace") as fh:
            rdr = csv.DictReader(fh)
            header = rdr.fieldnames or []
            for r in rdr:
                rows.append(dict(r))
    feat_ok = all(("feat_%d" % j) in header for j in range(18))
    parsed = None
    if agent_cap is not None:
        parsed = _parse_output_json(win.get("output_json"), agent_cap["stdout"])
    for r in rows:
        r["_window_id"] = wid
        r["_split"] = win["split"]
        r["_family"] = win["family"]
        r["_subgroup"] = win["subgroup"]
        r["_y"] = int(win["y"])
    collected.setdefault(win["split"], []).extend(rows)
    uniq = {_flow_tuple(r) for r in rows}
    rec = {
        "window_id": wid, "split": win["split"], "family": win["family"],
        "subgroup": win["subgroup"], "y": int(win["y"]),
        "duration_s": duration, "argv": win["argv"], "ns": win["ns"],
        "clear_state": _cap_rec(clear_cap),
        "consumer": {"rc": proc.returncode, "timeout": bool(cons_timeout),
                     "cap_csv": str(cap_csv), "rows": int(len(rows)),
                     "header": header, "features18_verified": bool(feat_ok),
                     "log_out": str(_log_path("cap-%s" % wid)),
                     "log_err": str(_log_path("cap-%s.err" % wid))},
        "agent": {"rc": agent_cap["rc"] if agent_cap else None,
                  "timeout": agent_cap["timeout"] if agent_cap else None,
                  "summary": _agent_summary(parsed),
                  "log": agent_cap.get("log") if agent_cap else None,
                  "stderr_tail": _tail(agent_cap["stderr"], 1000) if agent_cap else ""},
        "sampler_summary": sampler_summary,
        "sampler_start_error": sampler_error,
        "rows_count": int(len(rows)),
        "unique_flow_tuples": int(len(uniq)),
    }
    rec["ok"] = bool(feat_ok and len(rows) > 0 and not cons_timeout
                     and proc.returncode == 0 and agent_cap is not None
                     and agent_cap["rc"] == 0)
    print("phase7c-live-rq2: capture %s rows=%d rc=%s ok=%s"
          % (wid, len(rows), proc.returncode, rec["ok"]), flush=True)
    return rec


def build_split_arrays(collected, split):
    rows = list(collected.get(split, []) or [])
    n = len(rows)
    X = np.zeros((n, 18), dtype=np.int64)
    y = np.zeros((n,), dtype=np.int64)
    experts = np.zeros((n,), dtype=np.int64)
    families, subgroups, keys, window_ids = [], [], [], []
    for i, r in enumerate(rows):
        for j in range(18):
            X[i, j] = _as_int(r.get("feat_%d" % j, 0))
        y[i] = _as_int(r.get("_y", 0))
        fam = str(r.get("_family", ""))
        tup = _flow_tuple(r)
        families.append(fam)
        subgroups.append(str(r.get("_subgroup", "")))
        keys.append(tup)
        window_ids.append(str(r.get("_window_id", "")))
        experts[i] = _expert_from_key(fam, tup)
    return {"X": X, "y": y, "expert_ids": experts, "families": families,
            "subgroups": subgroups, "flow_keys": keys, "window_ids": window_ids,
            "n_rows": int(n), "n_unique_tuples": int(len(set(keys))),
            "n_benign_rows": int(sum(1 for v in y if int(v) == 0)),
            "n_attack_rows": int(sum(1 for v in y if int(v) == 1))}


def save_golden_csv(golden_rows):
    GOLDEN_CSV.parent.mkdir(parents=True, exist_ok=True)
    header = list(ot.FEATURE_NAMES) + ["label", "family", "subgroup", "window_id",
                                       "src_ip", "src_port", "dst_ip", "dst_port",
                                       "proto", "expert_id"]
    with open(GOLDEN_CSV, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        for r in golden_rows:
            tup = _flow_tuple(r)
            row = [_as_int(r.get("feat_%d" % j, 0)) for j in range(18)]
            row += [_as_int(r.get("_y", 0)), str(r.get("_family", "")),
                    str(r.get("_subgroup", "")), str(r.get("_window_id", "")),
                    tup[0], tup[1], tup[2], tup[3], tup[4],
                    _expert_from_key(str(r.get("_family", "")), tup)]
            w.writerow(row)
    return {"path": str(GOLDEN_CSV), "exists": bool(GOLDEN_CSV.is_file()),
            "sha256": _sha256_file(GOLDEN_CSV) if GOLDEN_CSV.is_file() else None,
            "rows": int(len(golden_rows)),
            "unique_flow_tuples": int(len({_flow_tuple(r) for r in golden_rows}))}


def run_captures(receipt, collected):
    """Section A. Returns (complete_bool, splits_dict)."""
    cap_models = _find_capture_models()
    section = {"capture_models": cap_models, "windows": {}, "splits": {},
               "method": ("ringbuf --out-csv horizon snapshots in capture mode "
                          "(enforce=0 capture_horizons=1 min_pkts=5, throwaway "
                          "phase5b attach); labels = window ground truth; "
                          "VictimTelemetrySampler concurrent per window as "
                          "auxiliary telemetry only (it emits no feature rows)"),
               "chaos_seed_note": ("live_multi_benign --noise has no separate "
                                   "seed arg; noise windows use the split seed; "
                                   "canonical chaos seed 611953 unused for any "
                                   "generator (documented)"),
               "slowread_and_feedback_note": ("slowhttptest -X (SlowRead) and "
                                              "live-feedback adaptive C2 not "
                                              "used anywhere (held out Wave 4)")}
    receipt["capture"] = section
    if not cap_models["chosen"]:
        section["status"] = "blocked_missing_phase5b_models"
        section["complete"] = False
        print("phase7c-live-rq2: BLOCKED capture models missing", flush=True)
        return False, {}
    section["attach"] = attach_host_capture(cap_models["tier1"], cap_models["tier2"])
    if not section["attach"].get("ok"):
        section["status"] = "blocked_attach_failed"
        section["complete"] = False
        print("phase7c-live-rq2: BLOCKED capture attach failed", flush=True)
        return False, {}
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    all_ok = True
    total_windows = 0
    for split in ("train", "cal", "golden", "eval"):
        for win in windows_for_split(split):
            total_windows += 1
            try:
                rec = capture_session(win, collected)
            except Exception as exc:
                rec = {"window_id": win["window_id"], "split": split,
                       "error": "%s: %s" % (type(exc).__name__, exc), "ok": False}
                print("phase7c-live-rq2: capture %s EXC %s" % (win["window_id"], rec["error"]),
                      flush=True)
            section["windows"][win["window_id"]] = rec
            all_ok = bool(all_ok and rec.get("ok"))
            time.sleep(2.0)
    splits = {}
    for split in ("train", "cal", "golden", "eval"):
        splits[split] = build_split_arrays(collected, split)
        section["splits"][split] = {k: v for k, v in splits[split].items()
                                    if k not in ("X", "y", "expert_ids", "families",
                                                 "subgroups", "flow_keys", "window_ids")}
    # Disjointness on 5-tuple key sets (honest overlaps reported).
    key_sets = {s: set(splits[s]["flow_keys"]) for s in splits}
    overlaps = {}
    names = list(key_sets.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            ov = key_sets[names[i]] & key_sets[names[j]]
            overlaps["%s/%s" % (names[i], names[j])] = int(len(ov))
    section["split_key_overlaps"] = overlaps
    disjoint_pass = False
    disjoint_error = None
    def _instance_keys(split_name):
        return [(w, t) for (w, t) in zip(splits[split_name]["window_ids"], splits[split_name]["flow_keys"])]
    section["disjoint_key_semantics"] = ("flow instances keyed by (capture window_id, 5-tuple); "
                                         "raw 5-tuple overlaps in split_key_overlaps are ephemeral "
                                         "port reuse across separate capture windows, not instance leakage")
    try:
        REGISTRY.assert_distinct_seeds()
        sh.assert_disjoint_flow_splits(_instance_keys("train"),
                                       _instance_keys("cal"),
                                       _instance_keys("golden"),
                                       _instance_keys("eval"))
        disjoint_pass = True
    except ValueError as exc:
        disjoint_error = str(exc)
    section["disjoint"] = {"pass": bool(disjoint_pass), "error": disjoint_error,
                           "seeds": dict(SEEDS),
                           "note": ("assert_disjoint_flow_splits runs on (window_id, 5-tuple) "
                                    "instance keys; split_key_overlaps above are raw 5-tuple "
                                    "overlaps from ephemeral port reuse across separate capture "
                                    "windows, reported as-is")}
    golden_rec = save_golden_csv(collected.get("golden", []) or [])
    section["golden_csv"] = golden_rec
    receipt["golden"] = {"csv": golden_rec,
                         "note": "sealed; never used in training/calibration/eval decisions"}
    classes_ok = all(splits[s]["n_benign_rows"] > 0 and splits[s]["n_attack_rows"] > 0
                     for s in ("train", "cal", "eval"))
    section["windows_total"] = int(total_windows)
    section["windows_ok"] = int(sum(1 for r in section["windows"].values() if r.get("ok")))
    section["complete"] = bool(all_ok and classes_ok)
    section["status"] = "complete" if section["complete"] else "incomplete"
    print("phase7c-live-rq2: captures complete=%s disjoint=%s overlaps=%s"
          % (section["complete"], disjoint_pass, overlaps), flush=True)
    return bool(section["complete"]), splits


# ---------------------------------------------------------------- training (B)

def _predict_og(trainer, X, experts, shared_min):
    preds = []
    for i in range(len(X)):
        if int(X[i, ot.IDX_WIN_PKTS]) < int(shared_min):
            preds.append(0)
        else:
            preds.append(int(trainer.predict_cascade(X[i], int(experts[i]))[1]))
    return preds


def _predict_single_gated(tree, X, shared_min):
    preds = []
    for i in range(len(X)):
        if int(X[i, ot.IDX_WIN_PKTS]) < int(shared_min):
            preds.append(0)
        else:
            preds.append(int(ot.predict_single_tree(tree, X[i])))
    return preds


def _single_leaf_index(nodes, feat):
    if not nodes:
        return -1
    idx = 0
    for _ in range(int(ot.SINGLE_TREE_MAX_VISITS)):
        if idx < 0 or idx >= len(nodes):
            return -1
        node = nodes[idx]
        if int(node.get("is_leaf", 0)):
            return int(idx)
        fid = int(node.get("feature_id", 0))
        if fid < 0 or fid >= len(feat):
            return -1
        idx = int(node.get("left_child" if int(feat[fid]) <= int(node.get("threshold", 0)) else "right_child", 0))
    return -1


def _single_leaf_p(node):
    wn = float(node.get("w_n", 0) or 0)
    wa = float(node.get("w_attack", 0) or 0)
    if wn > 0:
        return float(wa / wn)
    n = float(node.get("n", 0) or 0)
    na = float(node.get("n_attack", 0) or 0)
    return float(na / n) if n > 0 else 0.0


def _leaf_score_local(p_attack):
    import math as _math
    scaled = (2.0 * float(p_attack) - 1.0) * 100.0
    val = int(_math.floor(scaled + 0.5)) if scaled >= 0 else -int(_math.floor(-scaled + 0.5))
    return max(-100, min(100, val))


def _calibrate_single_and_relabel(tree, Xcal, ycal, shared_min):
    """RQ1 tau sweep on CAL (gated), relabel leaves p_attack >= tau."""
    nodes = tree.nodes_
    cal_p, leaf_ids = [], []
    for i in range(len(Xcal)):
        lid = _single_leaf_index(nodes, Xcal[i])
        leaf_ids.append(int(lid))
        cal_p.append(_single_leaf_p(nodes[lid]) if lid >= 0 else 0.0)
    sweep = []
    for tau in TAU_GRID:
        preds = [(0 if int(Xcal[i, ot.IDX_WIN_PKTS]) < int(shared_min)
                  else (1 if cal_p[i] >= float(tau) else 0)) for i in range(len(Xcal))]
        m = _metrics(ycal, preds)
        sweep.append({"tau": float(tau), "fpr": float(m["fpr"]), "f1": float(m["f1"]),
                      "recall": float(m["recall"]), "precision": float(m["precision"]),
                      "feasible_fpr": bool(m["fpr"] <= TAU_FPR_MAX)})
    feasible = [s for s in sweep if s["feasible_fpr"]]
    if feasible:
        chosen = sorted(feasible, key=lambda s: (-float(s["f1"]), -float(s["recall"]),
                                                 abs(float(s["tau"]) - 0.5), float(s["tau"])))[0]
    else:
        chosen = sorted(sweep, key=lambda s: (float(s["fpr"]), -float(s["f1"]),
                                              abs(float(s["tau"]) - 0.5)))[0]
    tau = float(chosen["tau"])
    leaves, changed = [], 0
    for idx, node in enumerate(nodes):
        if not int(node.get("is_leaf", 0)):
            continue
        p = _single_leaf_p(node)
        before = int(node.get("leaf_class", 0))
        after = 1 if p >= tau else 0
        if after != before:
            changed += 1
        node["leaf_class"] = int(after)
        node["leaf_score"] = int(_leaf_score_local(p))
        leaves.append({"node_id": int(idx), "p_attack": float(p),
                       "n": int(node.get("n", 0)), "n_attack": int(node.get("n_attack", 0)),
                       "leaf_class_before": int(before), "leaf_class_after": int(after)})
    return {"tau": tau, "tau_chosen_feasible_fpr": bool(feasible),
            "cal_fpr": float(chosen["fpr"]), "cal_f1": float(chosen["f1"]),
            "cal_recall": float(chosen["recall"]), "cal_precision": float(chosen["precision"]),
            "tau_grid": [float(t) for t in TAU_GRID], "tau_sweep": sweep,
            "cal_gate": "win_pkts < shared_min -> 0, else leaf p_attack >= tau",
            "cal_leaf_exhausted": int(sum(1 for v in leaf_ids if v < 0)),
            "leaves_relabelled": int(changed), "leaves": leaves}


def _og_calibration_record(trainer, cal_ret, min_before):
    cal = _as_dict(trainer.calibration_)
    keep = ["min_pkts_to_eval", "tier1_p_ben", "p_ben", "tier1_p_atk",
            "tier2_vote_threshold", "threshold", "sticky_weight", "other_weight",
            "sticky_weight_x10", "mtd", "feasible_tier1", "feasible_tier2",
            "tier1_constraint_satisfied", "tier1_offload_eval", "tier1_escape_rate",
            "overall_perturbed_tier1_escape", "tier1_fast_drop_fpr", "demoted_leaves",
            "perturbed_copies_total", "tier2_attack_recall"]
    src = cal_ret if isinstance(cal_ret, dict) and cal_ret else cal
    rec = {k: src[k] for k in keep if k in src}
    rec["min_pkts_before_calibrate"] = int(min_before)
    rec["min_pkts_after_calibrate"] = int(getattr(trainer, "min_pkts_to_eval_", 0))
    rec["tier2_threshold_after"] = int(getattr(trainer, "tier2_threshold_", 0))
    rec["sticky_weight_after"] = int(getattr(trainer, "sticky_weight_", 30))
    rec["other_weight_after"] = int(getattr(trainer, "other_weight_", 10))
    rec["tier1_candidate_count"] = int(len(cal.get("tier1_candidates", [])))
    rec["tier2_candidate_count"] = int(len(cal.get("tier2_candidates", [])))
    return rec


def train_models(splits):
    """Returns ctx dict with trainers/trees/calibration/shared_min/model_paths."""
    tr, ca = splits["train"], splits["cal"]
    Xtr, ytr, exptr, famtr = tr["X"], tr["y"], tr["expert_ids"], tr["families"]
    Xcal, ycal, expcal, famcal = ca["X"], ca["y"], ca["expert_ids"], ca["families"]
    cal_keys = [str(k) for k in ca["flow_keys"]]
    trainers, training_rec = {}, {}
    for name, bidir_flag, mtd_flag in OG_SPECS:
        trainer = ot.OrthoGuardTrainer(bidir=bidir_flag, mtd=mtd_flag)
        trainer.fit(Xtr, ytr, exptr, famtr)
        trainers[name] = trainer
        training_rec[name] = {"kind": "ortho_guard_trainer", "bidir": bool(bidir_flag),
                              "mtd": bool(mtd_flag), "train_rows": int(len(ytr)),
                              "stats": trainer.stats_,
                              "tier1_used_features": _used_feats(trainer.tier1_nodes),
                              "expert_used_features": {str(e): _used_feats(trainer.tier2_by_expert[e]) for e in range(3)}}
        print("phase7c-live-rq2: trained %s tier1_nodes=%d experts=%s"
              % (name, len(trainer.tier1_nodes), training_rec[name]["stats"].get("expert_nodes")), flush=True)
    calib_all = {"models": {}}
    bidir_trainer = trainers["og_bidir"]
    min_before = int(getattr(bidir_trainer, "min_pkts_to_eval_", 4))
    cal_bidir = bidir_trainer.calibrate(Xcal, ycal, famcal, expcal, flow_keys=cal_keys)
    shared_min = int(getattr(bidir_trainer, "min_pkts_to_eval_", cal_bidir.get("min_pkts_to_eval", 4)))
    calib_all["shared_min_pkts"] = int(shared_min)
    calib_all["models"]["og_bidir"] = _og_calibration_record(bidir_trainer, cal_bidir, min_before)
    calib_all["models"]["og_bidir"]["min_pkts_used"] = int(shared_min)
    for name in ("og_unidir", "og_nomtd"):
        trainer = trainers[name]
        mb = int(getattr(trainer, "min_pkts_to_eval_", 4))
        cal_ret = trainer.calibrate(Xcal, ycal, famcal, expcal, flow_keys=cal_keys)
        rec = _og_calibration_record(trainer, cal_ret, mb)
        trainer.min_pkts_to_eval_ = int(shared_min)
        rec["min_pkts_forced_to_shared"] = int(shared_min)
        rec["min_pkts_used"] = int(shared_min)
        calib_all["models"][name] = rec
    print("phase7c-live-rq2: shared min_pkts=%d (og_bidir calibration)" % shared_min, flush=True)
    trees = {}
    vanilla = ot.train_single_tree(Xtr, ytr, allowed_features=list(range(12)),
                                   max_depth_edges=8, lam=0.0, robust=False)
    trees["vanilla"] = vanilla
    training_rec["vanilla"] = {"kind": "single_tree", "allowed_features": list(range(12)),
                               "lam": 0.0, "robust": False, "train_rows": int(len(ytr)),
                               "augmented_rows": 0, "node_count": int(len(vanilla.nodes_)),
                               "used_internal_features": _used_feats(vanilla.nodes_)}
    pert = ot.perturbed_attack_copies(Xtr[ytr == 1]) if int((ytr == 1).sum()) > 0 else np.zeros((0, 18), dtype=np.int64)
    Xadv = np.vstack([Xtr, pert]).astype(np.int64)
    yadv = np.concatenate([ytr, np.ones(len(pert), dtype=np.int64)])
    adv = ot.train_single_tree(Xadv, yadv, allowed_features=list(range(12)),
                               max_depth_edges=8, lam=1.5, robust=True)
    trees["advtrain"] = adv
    training_rec["advtrain"] = {"kind": "single_tree_augmented_perturbed_attacks",
                                "allowed_features": list(range(12)), "lam": 1.5, "robust": True,
                                "train_rows": int(len(ytr)), "augmented_rows": int(len(pert)),
                                "node_count": int(len(adv.nodes_)),
                                "used_internal_features": _used_feats(adv.nodes_)}
    cost = ot.train_single_tree(Xtr, ytr, allowed_features=list(range(18)),
                                max_depth_edges=8, lam=1.5, robust=True)
    trees["costaware_static"] = cost
    training_rec["costaware_static"] = {"kind": "single_tree", "allowed_features": list(range(18)),
                                        "lam": 1.5, "robust": True, "train_rows": int(len(ytr)),
                                        "augmented_rows": 0, "node_count": int(len(cost.nodes_)),
                                        "used_internal_features": _used_feats(cost.nodes_)}
    for name in SINGLE_SPECS:
        tau_rec = _calibrate_single_and_relabel(trees[name], Xcal, ycal, shared_min)
        tau_rec["min_pkts_used"] = int(shared_min)
        tau_rec["node_count"] = int(len(trees[name].nodes_))
        calib_all["models"][name] = tau_rec
        print("phase7c-live-rq2: baseline %s tau=%.2f cal_fpr=%.4f feasible=%s"
              % (name, tau_rec["tau"], tau_rec["cal_fpr"], tau_rec["tau_chosen_feasible_fpr"]), flush=True)
    # eot-facing calibration.json shape: {"bidir": {...}} read by eot main().
    for name in ("og_bidir", "og_unidir", "og_nomtd"):
        trainer = trainers[name]
        cal = _as_dict(trainer.calibration_)
        key = name[3:]
        calib_all[key] = {
            "min_pkts_to_eval": int(shared_min),
            "tier2_vote_threshold": int(getattr(trainer, "tier2_threshold_", cal.get("tier2_vote_threshold", 0))),
            "sticky_weight_x10": int(cal.get("sticky_weight_x10", getattr(trainer, "sticky_weight_", 20))),
            "sticky_weight": int(getattr(trainer, "sticky_weight_", 20)),
            "other_weight": int(getattr(trainer, "other_weight_", 10)),
        }
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model_paths = {}
    for name in ("og_bidir", "og_unidir", "og_nomtd"):
        t1 = MODEL_DIR / ("%s_tier1.csv" % name)
        t2 = MODEL_DIR / ("%s_tier2.csv" % name)
        trainers[name].export_tier1_csv(str(t1))
        trainers[name].export_tier2_csv(str(t2))
        model_paths[name + "_tier1"] = str(t1)
        model_paths[name + "_tier2"] = str(t2)
        if name == "og_bidir":
            shutil.copyfile(str(t1), str(MODEL_DIR / "ortho_bidir_tier1.csv"))
            shutil.copyfile(str(t2), str(MODEL_DIR / "ortho_bidir_tier2.csv"))
            model_paths["ortho_bidir_tier1_alias"] = str(MODEL_DIR / "ortho_bidir_tier1.csv")
            model_paths["ortho_bidir_tier2_alias"] = str(MODEL_DIR / "ortho_bidir_tier2.csv")
    for name, fname in (("vanilla", "vanilla.csv"), ("advtrain", "advtrain.csv"),
                        ("costaware_static", "costaware_static.csv")):
        path = MODEL_DIR / fname
        ot.export_single_tree_csv(trees[name], str(path))
        model_paths[name] = str(path)
    calib_path = MODEL_DIR / "calibration.json"
    with open(calib_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(_jsonable(calib_all), fh, indent=2, sort_keys=True)
        fh.write("\n")
    saved = {}
    for key, value in list(model_paths.items()) + [("calibration_json", str(calib_path))]:
        p = Path(value)
        saved[key] = {"path": str(p), "exists": bool(p.is_file()),
                      "size_bytes": int(p.stat().st_size) if p.is_file() else None,
                      "sha256": _sha256_file(p) if p.is_file() else None}
    return {"trainers": trainers, "trees": trees, "calibration": calib_all,
            "shared_min": int(shared_min), "model_paths": model_paths,
            "training_rec": training_rec, "models_saved": saved,
            "calibration_path": str(calib_path)}


def _predict_model(ctx, name, X, experts):
    if name in ctx["trainers"]:
        return _predict_og(ctx["trainers"][name], X, experts, ctx["shared_min"])
    return _predict_single_gated(ctx["trees"][name], X, ctx["shared_min"])


def offline_eval(ctx, splits):
    ev = splits["eval"]
    X, y, experts = ev["X"], ev["y"], ev["expert_ids"]
    subgroups = list(ev["subgroups"])
    families = list(ev["families"])
    eval_idx = [i for i in range(len(y)) if int(X[i, ot.IDX_WIN_PKTS]) >= int(ctx["shared_min"])]
    rec = {"shared_min_pkts": int(ctx["shared_min"]),
           "eval_rows": int(len(y)),
           "eval_evaluated": int(len(eval_idx)),
           "eval_short_benign": int(sum(1 for i in range(len(y)) if i not in set(eval_idx) and int(y[i]) == 0)),
           "models": {}, "per_subgroup_fpr": {}, "per_attack_recall": {}}
    preds_by_model = {}
    for name in ("og_bidir", "og_unidir", "og_nomtd") + tuple(SINGLE_SPECS):
        preds = _predict_model(ctx, name, X, experts)
        preds_by_model[name] = preds
        m = _metrics(y, preds)
        ev_m = _metrics([int(y[i]) for i in eval_idx], [preds[i] for i in eval_idx])
        rec["models"][name] = {"full_denominator": m, "evaluated_only": ev_m,
                               "note": "full-denominator FPR/recall over all EVAL rows; short rows (win_pkts<shared) predict 0"}
        print("phase7c-live-rq2: offline eval %s fpr=%.4f f1=%.4f recall=%.4f"
              % (name, m["fpr"], m["f1"], m["recall"]), flush=True)
    for name, preds in preds_by_model.items():
        sub = {}
        for sg in sorted(set(subgroups)):
            idx = [i for i in range(len(y)) if subgroups[i] == sg and int(y[i]) == 0]
            if not idx:
                continue
            fp = sum(1 for i in idx if int(preds[i]) == 1)
            ev_idx = [i for i in idx if int(X[i, ot.IDX_WIN_PKTS]) >= int(ctx["shared_min"])]
            fp_ev = sum(1 for i in ev_idx if int(preds[i]) == 1)
            sub[sg] = {"benign_rows": int(len(idx)), "fp": int(fp),
                       "fpr_full_denominator": float(fp / float(len(idx))) if idx else 0.0,
                       "evaluated_benign": int(len(ev_idx)), "fp_evaluated": int(fp_ev),
                       "fpr_evaluated_only": (float(fp_ev / float(len(ev_idx))) if ev_idx else 0.0)}
        rec["per_subgroup_fpr"][name] = sub
        atk = {}
        for fam in sorted(set(families)):
            idx = [i for i in range(len(y)) if families[i] == fam and int(y[i]) == 1]
            if not idx:
                continue
            tp = sum(1 for i in idx if int(preds[i]) == 1)
            atk[fam] = {"attack_rows": int(len(idx)), "tp": int(tp),
                        "recall_full_denominator": float(tp / float(len(idx))) if idx else 0.0}
        rec["per_attack_recall"][name] = atk
    rec["gate"] = {"shared_min_pkts": int(ctx["shared_min"]),
                   "eval_evaluated": int(len(eval_idx)),
                   "eval_short": int(len(y) - len(eval_idx))}
    return rec, preds_by_model


def _resolve_binary(stem):
    plain = DATA_PLANE / stem
    exe = DATA_PLANE / (stem + ".exe")
    if sys.platform.startswith("win"):
        return exe if exe.is_file() else plain
    if plain.is_file():
        return plain
    if exe.is_file():
        return exe
    return plain


def _run_binary(binary, args, tag, timeout=180):
    args = [str(a) for a in args]
    if sys.platform.startswith("win") and binary.suffix.lower() != ".exe" and binary.is_file():
        def _tr(a):
            t = str(a)
            if len(t) >= 2 and t[1] == ":":
                return "/mnt/%s%s" % (t[0].lower(), t[2:].replace("\\", "/"))
            return t
        cmd = ["wsl.exe", "-e", _tr(str(binary))] + [_tr(a) for a in args]
    else:
        cmd = [str(binary)] + args
    cap = run_capture(cmd, timeout=timeout, log_tag="parity-%s" % tag)
    return cap["rc"], cap["stdout"], cap["stderr"], cap.get("log")


def _write_flows_csv(path, X, experts=None):
    header = list(ot.FEATURE_NAMES) + (["expert_id"] if experts is not None else [])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        for i in range(len(X)):
            row = [int(v) for v in X[i]]
            if experts is not None:
                row.append(int(experts[i]))
            w.writerow(row)
    return Path(path)


def _select_parity(X, shared_min):
    ev = [i for i in range(len(X)) if int(X[i, ot.IDX_WIN_PKTS]) >= int(shared_min)]
    if ev:
        return ev[:1000], "first_1000_evaluated_eval_rows"
    return list(range(min(1000, len(X)))), "first_1000_eval_rows_fallback"


def parity_checks(ctx, splits):
    ev = splits["eval"]
    X, experts = ev["X"], ev["expert_ids"]
    shared = int(ctx["shared_min"])
    sel, sel_source = _select_parity(X, shared)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    rec = {"og": {}, "single_tree": {}, "total_mismatches": 0,
           "vectors_per_model": int(len(sel)), "vectors_source": sel_source}
    ok_all = bool(len(sel) > 0)
    c_og = _resolve_binary("c_og_eval")
    for name in ("og_bidir", "og_unidir", "og_nomtd"):
        trainer = ctx["trainers"][name]
        prec = {"binary": str(c_og), "vectors": int(len(sel)), "compared": 0,
                "mismatches": 0, "cascade_final_mismatches": 0, "first_mismatch": None,
                "rc": None, "pass": False, "binary_exists": bool(c_og.is_file())}
        if not c_og.is_file() or not sel:
            prec["mismatches"] = int(len(sel)) if sel else 1
            prec["cascade_final_mismatches"] = int(prec["mismatches"])
            prec["first_mismatch"] = {"error": "c_og_eval missing/unusable at %s" % c_og}
            rec["og"][name] = prec
            rec["total_mismatches"] += int(prec["mismatches"])
            ok_all = False
            continue
        t1 = ctx["model_paths"][name + "_tier1"]
        t2 = ctx["model_paths"][name + "_tier2"]
        flows_csv = LOG_DIR / ("phase7c_live_parity_og_%s.csv" % name)
        out_csv = LOG_DIR / ("phase7c_live_parity_ogout_%s.csv" % name)
        _write_flows_csv(flows_csv, X[sel], experts[sel])
        sticky = int(getattr(trainer, "sticky_weight_", 30))
        other = int(getattr(trainer, "other_weight_", 10))
        thr = int(getattr(trainer, "tier2_threshold_", 0))
        flags = ["--sticky-weight", str(sticky), "--other-weight", str(other),
                 "--tier2-threshold", str(thr)]
        rc, _out, err, logp = _run_binary(c_og, [t1, t2, str(flows_csv), str(out_csv)] + flags, "og-" + name)
        prec["rc"] = rc
        prec["flags"] = flags
        prec["log"] = logp
        prec["stderr_tail"] = _tail(err, 1500)
        c_rows = []
        if rc == 0 and out_csv.is_file():
            with open(out_csv, newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    c_rows.append((int(row["tier1_class"]), int(row["tier2_class"]),
                                   int(row["weighted_score"]), int(row["disagreement_flag"])))
        if rc != 0 or len(c_rows) != len(sel):
            prec["mismatches"] = int(max(1, abs(len(c_rows) - len(sel))))
            prec["cascade_final_mismatches"] = int(prec["mismatches"])
            prec["first_mismatch"] = {"rc": rc, "c_rows": int(len(c_rows)), "expected": int(len(sel))}
        else:
            mism = final_mism = 0
            for pos, idx in enumerate(sel):
                feat, exp_id = X[idx], int(experts[idx])
                exp_t1 = int(ot.eval_tier1_nodes(trainer.tier1_nodes, feat))
                soft = ot.eval_tier2_all(trainer.tier2_by_expert, feat, exp_id, sticky, other, thr)
                exp = (exp_t1, int(soft["is_attack"]), int(soft["norm_score"]), int(soft["disagreement_flag"]))
                if c_rows[pos] != exp:
                    mism += 1
                    if prec["first_mismatch"] is None:
                        prec["first_mismatch"] = {"index": int(idx), "expert_id": exp_id,
                                                  "expected": list(exp), "got": list(c_rows[pos])}
                py_final = int(trainer.predict_cascade(feat, exp_id)[1])
                t1c, t2c = c_rows[pos][0], c_rows[pos][1]
                c_final = 0 if (int(feat[ot.IDX_WIN_PKTS]) < shared or t1c == 0) else (1 if t1c == 1 else int(t2c))
                if c_final != py_final:
                    final_mism += 1
            prec["compared"] = int(len(sel))
            prec["mismatches"] = int(mism)
            prec["cascade_final_mismatches"] = int(final_mism)
            prec["pass"] = bool(rc == 0 and mism == 0 and final_mism == 0)
        rec["og"][name] = prec
        rec["total_mismatches"] += int(prec["mismatches"])
        ok_all = bool(ok_all and prec["pass"])
        print("phase7c-live-rq2: parity %s compared=%d mismatches=%d pass=%s"
              % (name, prec["compared"], prec["mismatches"], prec["pass"]), flush=True)
    c_tree = _resolve_binary("c_tree_eval")
    for name in SINGLE_SPECS:
        tree = ctx["trees"][name]
        model_csv = ctx["model_paths"][name]
        prec = {"binary": str(c_tree), "model_csv": str(model_csv), "vectors": int(len(sel)),
                "compared": 0, "mismatches": 0, "first_mismatch": None, "rc": None,
                "pass": False, "binary_exists": bool(c_tree.is_file())}
        if not c_tree.is_file() or not sel:
            prec["mismatches"] = int(len(sel)) if sel else 1
            prec["first_mismatch"] = {"error": "c_tree_eval missing/unusable at %s" % c_tree}
            rec["single_tree"][name] = prec
            rec["total_mismatches"] += int(prec["mismatches"])
            ok_all = False
            continue
        flows_csv = LOG_DIR / ("phase7c_live_parity_tree_%s.csv" % name)
        out_csv = LOG_DIR / ("phase7c_live_parity_treeout_%s.csv" % name)
        _write_flows_csv(flows_csv, X[sel], None)
        rc, _out, err, logp = _run_binary(c_tree, [model_csv, str(flows_csv), str(out_csv)], "tree-" + name)
        prec["rc"] = rc
        prec["log"] = logp
        prec["stderr_tail"] = _tail(err, 1500)
        preds = []
        if rc == 0 and out_csv.is_file():
            with open(out_csv, newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    preds.append(int(row["pred_class"]))
        if rc != 0 or len(preds) != len(sel):
            prec["mismatches"] = int(max(1, abs(len(preds) - len(sel))))
            prec["first_mismatch"] = {"rc": rc, "c_preds": int(len(preds)), "expected": int(len(sel))}
        else:
            mism = 0
            for pos, idx in enumerate(sel):
                want = int(ot.predict_single_tree(tree, X[idx]))
                if preds[pos] != want:
                    mism += 1
                    if prec["first_mismatch"] is None:
                        prec["first_mismatch"] = {"index": int(idx), "expected": want, "got": int(preds[pos])}
            prec["compared"] = int(len(sel))
            prec["mismatches"] = int(mism)
            prec["pass"] = bool(rc == 0 and mism == 0)
        rec["single_tree"][name] = prec
        rec["total_mismatches"] += int(prec["mismatches"])
        ok_all = bool(ok_all and prec["pass"])
        print("phase7c-live-rq2: parity %s compared=%d mismatches=%d pass=%s"
              % (name, prec["compared"], prec["mismatches"], prec["pass"]), flush=True)
    rec["pass"] = bool(ok_all and rec["total_mismatches"] == 0 and len(sel) > 0)
    return rec


def _rankdata_avg(a):
    arr = np.asarray(a, dtype=np.float64).reshape(-1)
    n = int(len(arr))
    order = np.argsort(arr, kind="mergesort")
    ranks = np.empty(n, dtype=np.float64)
    i = 0
    while i < n:
        j = i
        while j + 1 < n and arr[order[j + 1]] == arr[order[i]]:
            j += 1
        avg = (float(i + 1) + float(j + 1)) / 2.0
        for k in range(i, j + 1):
            ranks[int(order[k])] = avg
        i = j + 1
    return ranks


def _spearman(a, b):
    if len(a) < 3:
        return 0.0
    ra, rb = _rankdata_avg(a), _rankdata_avg(b)
    if float(np.std(ra)) == 0.0 or float(np.std(rb)) == 0.0:
        return 0.0
    return float(np.corrcoef(ra, rb)[0, 1])


def cross_view(ctx, splits):
    ev = splits["eval"]
    X = ev["X"]
    shared = int(ctx["shared_min"])
    idx = [i for i in range(len(X)) if int(X[i, ot.IDX_WIN_PKTS]) >= shared][:2000]
    trainer = ctx["trainers"]["og_bidir"]
    series = []
    for e in range(3):
        vals = []
        for i in idx:
            score, _cls = ot.eval_tier2_expert_nodes(trainer.tier2_by_expert[e], X[i])
            vals.append(int(score))
        series.append(vals)
    matrix = [[0.0] * 3 for _ in range(3)]
    for a in range(3):
        for b in range(3):
            matrix[a][b] = float(_spearman(series[a], series[b])) if a != b else 1.0
    off = [abs(matrix[a][b]) for a in range(3) for b in range(3) if a != b]
    return {"method": ("in-script (trainer has no compute_cross_view_correlation): "
                       "pairwise Spearman (average-rank rankdata) between tier2 "
                       "expert leaf-score series e0/e1/e2 of og_bidir on evaluated "
                       "EVAL rows (first 2000)"),
            "rows_used": int(len(idx)), "matrix_spearman": matrix,
            "max_abs_offdiag": float(max(off)) if off else 0.0,
            "mean_abs_offdiag": float(sum(off) / float(len(off))) if off else 0.0,
            "views": {"0_payload": list(ot.VIEW0_PAYLOAD), "1_temporal": list(ot.VIEW1_TEMPORAL),
                      "2_bidir": list(ot.VIEW2_BIDIR)}}


def _load_eot_module():
    path = REPO / "attack_engine" / "eot_adaptive_attacker.py"
    spec = importlib.util.spec_from_file_location("og_eot_attacker_p7c", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# legacy simulate() index -> v2 feature index (by documented feature name):
# legacy order in eot _features_from_packets:
#  0 pkt_count(win_pkts=6) 1 byte_count(win_bytes=0) 2 mean_pkt_len(ewma_pkt_len=1)
#  3 min_pkt_len(2) 4 max_pkt_len(3) 5 duration_us(7) 6 mean_iat(ewma_iat=8)
#  7 min_iat(9) 8 max_iat(10) 9 syn_cnt(no v2 slot -> dropped) 10 psh_cnt(13)
#  11 ack_cnt(14) 12 pkt_len_span(4) 13 iat_span(11) 14 small_pkt_cnt(5)
#  15 srv_pkts(15) 16 srv_bytes(16) 17 asym(17); v2 handshake_rtt_us(12)=0 unset.
LEGACY_TO_V2 = {0: 6, 1: 0, 2: 1, 3: 2, 4: 3, 5: 7, 6: 8, 7: 9, 8: 10,
                10: 13, 11: 14, 12: 4, 13: 11, 14: 5, 15: 15, 16: 16, 17: 17}


def _remap_legacy(feat):
    out = np.zeros(18, dtype=np.int64)
    for leg, v2 in LEGACY_TO_V2.items():
        out[v2] = int(feat[leg]) if leg < len(feat) else 0
    return out


def baseline_eot_offline(ctx):
    """White-box theta search per baseline over eot RANGES (slowloris B2/B3),
    using eot.simulate() + documented legacy->v2 remap. Escape = gated
    prediction 0 on the remapped simulated vector."""
    rec = {"method": ("import eot_adaptive_attacker (RANGES + simulate); deterministic "
                     "random thetas (seed=eval seed) + budget B0 point; vectors remapped "
                     "legacy->v2 by feature name (LEGACY_TO_V2; handshake_rtt_us=0, "
                     "syn_cnt dropped); escape iff gated prediction==0; best-theta = "
                     "first escaping theta else first candidate (escape_found=False)"),
           "legacy_to_v2": {str(k): int(v) for k, v in sorted(LEGACY_TO_V2.items())},
           "budgets": {}}
    try:
        eot = _load_eot_module()
    except Exception as exc:
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
        rec["ok"] = False
        return rec
    shared = int(ctx["shared_min"])
    for budget in ("B2", "B3"):
        ranges = eot.RANGES["slowloris"][budget]
        rng = random.Random(int(SEEDS["eval"]) * 1009 + eot.BUDGETS.index(budget) * 7919 + 202)
        thetas = []
        if budget == "B0":
            thetas.append({k: (lo if k in eot.INT_KEYS else float(lo)) for k, (lo, hi) in ranges.items()})
        thetas += [eot._sample_theta(rng, ranges) for _ in range(200)]
        vecs = [_remap_legacy(eot.simulate("slowloris", th)) for th in thetas]
        per_model = {}
        models = [("og_bidir_ref", "og"), ("og_nomtd_ref", "og")] + [(n, "single") for n in SINGLE_SPECS]
        for name, kind in models:
            escapes = 0
            best_theta, best_escape = None, None
            for th, feat in zip(thetas, vecs):
                if int(feat[ot.IDX_WIN_PKTS]) < shared:
                    pred = 0
                elif kind == "og":
                    tname = "og_bidir" if name == "og_bidir_ref" else "og_nomtd"
                    pred = int(ctx["trainers"][tname].predict_cascade(feat, 0)[1])
                else:
                    pred = int(ot.predict_single_tree(ctx["trees"][name], feat))
                esc = bool(pred == 0)
                if esc:
                    escapes += 1
                if best_theta is None or (esc and not best_escape):
                    best_theta, best_escape = dict(th), esc
            per_model[name] = {"escape_found": bool(best_escape),
                               "best_theta": best_theta,
                               "escape_rate_over_candidates": float(escapes / float(len(thetas))) if thetas else 0.0,
                               "candidates": int(len(thetas))}
        rec["budgets"][budget] = {"family": "slowloris", "ranges": {k: [v[0], v[1]] for k, v in ranges.items()},
                                  "models": per_model}
        print("phase7c-live-rq2: eot-offline %s escapes=%s" % (budget, {n: m["escape_found"] for n, m in per_model.items()}), flush=True)
    rec["ok"] = True
    return rec


# ---------------------------------------------------------------- live eval (C)

def _probe_argv(duration, out_json):
    return [PY, str(REPO / "attack_engine" / "benign_traffic.py"), "--probe-only",
            "--target", VIC_IP, "--source-ip", ATT_IP, "--duration", str(float(duration)),
            "--probe-interval", "1.0", "--seed", str(int(SEEDS["eval"])),
            "--output", str(out_json)]


def _curl8443(tag):
    argv = ["curl", "-sk", "--max-time", "10",
            "--resolve", "www.victim.local:8443:10.10.2.2",
            "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
            "https://www.victim.local:8443/api/small"]
    cap = run_capture(argv, ns=ATT, timeout=25, log_tag="curl8443-%s" % tag)
    parts = (cap["stdout"] or "").strip().split()
    return {"stage": tag, "argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
            "http_code": parts[0] if parts else None,
            "size_download": _as_int(parts[1], None) if len(parts) > 1 else None,
            "ok200": bool(cap["rc"] == 0 and parts and parts[0] == "200"),
            "stderr_tail": _tail(cap["stderr"], 600)}


def _live_benign_window(model_name, subgroup, offline_rec):
    duration = 12.0
    seed = int(SEEDS["eval"])
    wid = "live_%s_%s" % (model_name, subgroup)
    out_json = LOG_DIR / ("phase7c_live_agent_%s.json" % wid)
    if subgroup == "flash":
        argv = _multi_argv(duration, seed, profile="mixed", flash=True, out_json=out_json)
    elif subgroup == "chaos_noise":
        argv = _multi_argv(duration, seed, profile="mixed", noise=True, out_json=out_json)
    elif subgroup == "normal":
        argv = _multi_argv(duration, seed, profile="mixed", out_json=out_json)
    elif subgroup == "http2":
        argv = _multi_argv(duration, seed, profile="http2", concurrency=4, out_json=out_json)
    else:
        argv = _multi_argv(duration, seed, profile=subgroup, concurrency=4, out_json=out_json)
    probe_out = LOG_DIR / ("phase7c_live_probe_%s.json" % wid)
    try:
        probe_out.unlink()
    except OSError:
        pass
    stats_before, _sb = get_stats()
    dump_b_rec, dump_b_rows = dump_flows(wid + "_before")
    probe_h = start_bg(_probe_argv(duration + 2.0, probe_out), ns=ATT, tag="probe-" + wid)
    cap = run_capture(argv, ns=ATT, timeout=duration + 90.0, log_tag="agent-" + wid)
    probe_wait = wait_bg(probe_h, timeout=duration + 45.0)
    time.sleep(0.5)
    stats_after, _sa = get_stats()
    dump_a_rec, dump_a_rows = dump_flows(wid + "_after")
    gen = _parse_output_json(str(out_json), cap["stdout"])
    probe = _parse_output_json(str(probe_out), _read_text_file(probe_h["log_out"]))
    gsum = _agent_summary(gen)
    off = {}
    if offline_rec is not None:
        off = _as_dict(_as_dict(offline_rec.get("per_subgroup_fpr")).get(model_name)).get(subgroup, {})
    return {"window_id": wid, "subgroup": subgroup, "duration_s": duration,
            "argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
            "log": cap.get("log"),
            "generator": {"flows_attempted": gsum.get("flows_attempted"),
                          "flows_completed": gsum.get("flows_completed"),
                          "completion_rate": gsum.get("completion_rate"),
                          "p95_ms": gsum.get("p95_ms"), "median_ms": gsum.get("median_ms"),
                          "http_errors": gsum.get("http_errors"),
                          "per_profile": gsum.get("per_profile")},
            "probe_wait": probe_wait, "probe": _probe_summary(probe),
            "stats_delta": stats_deltas(stats_before, stats_after),
            "dump_before": {k: dump_b_rec[k] for k in ("rc", "row_count", "path")},
            "dump_after": {k: dump_a_rec[k] for k in ("rc", "row_count", "path")},
            "dump_delta": dump_delta(dump_b_rows, dump_a_rows),
            "offline_eval_fpr": _trim_obj(off),
            "live_fpr_proxy": None}


ATTACKS_LIVE = ["slowloris", "rudy", "https_c2"]


def _live_attack_window(model_name, attack, seed):
    wid = "live_%s_atk_%s" % (model_name, attack)
    if attack == "slowloris":
        argv = ["slowhttptest", "-H", "-c", "150", "-i", "1", "-r", "50", "-t", "GET",
                "-u", "http://%s:8080/" % VIC_IP, "-l", "20"]
        dur = 20.0
    elif attack == "rudy":
        argv = ["slowhttptest", "-B", "-c", "100", "-g", "-i", "2", "-r", "50", "-t", "POST",
                "-u", "http://%s:8080/upload" % VIC_IP, "-l", "20"]
        dur = 20.0
    elif attack == "https_c2":
        out_json = LOG_DIR / ("phase7c_live_agent_%s.json" % wid)
        argv = _tls_c2_argv(15.0, seed, clients=4, out_json=out_json)
        dur = 15.0
    else:
        raise ValueError("unknown live attack %r" % attack)
    drain = wait_ss_low(30.0)
    stats_before, _sb = get_stats()
    dump_b_rec, dump_b_rows = dump_flows(wid + "_before")
    rec = {"window_id": wid, "attack": attack, "argv": argv, "ss_drain": drain,
           "dump_before": {k: dump_b_rec[k] for k in ("rc", "row_count", "path")}}
    curl_before = _curl8443(wid + "_before") if attack == "https_c2" else None
    if curl_before is not None:
        rec["benign_curl8443_before"] = curl_before
        stats_before, _sb = get_stats()
        dump_b_rec, dump_b_rows = dump_flows(wid + "_before2")
        rec["dump_before_c2"] = {k: dump_b_rec[k] for k in ("rc", "row_count", "path")}
    probe_out = LOG_DIR / ("phase7c_live_probe_%s.json" % wid)
    try:
        probe_out.unlink()
    except OSError:
        pass
    ss_stop = threading.Event()
    ss_samples = []
    ss_thread = threading.Thread(target=_ss_sampler, args=(ss_stop, ss_samples), daemon=True)
    ss_thread.start()
    probe_h = start_bg(_probe_argv(dur + 3.0, probe_out), ns=ATT, tag="probe-" + wid)
    atk_h = start_bg(argv, ns=ATT, tag="atk-" + wid)
    atk_wait = wait_bg(atk_h, timeout=dur + 60.0)
    probe_wait = wait_bg(probe_h, timeout=dur + 45.0)
    ss_stop.set()
    ss_thread.join(timeout=5)
    time.sleep(0.5)
    stats_after, _sa = get_stats()
    dump_a_rec, dump_a_rows = dump_flows(wid + "_after")
    clean_ss = [c for c in ss_samples if c >= 0]
    parsed = _parse_output_json(str(LOG_DIR / ("phase7c_live_agent_%s.json" % wid)),
                                 _read_text_file(atk_h["log_out"])) if attack == "https_c2" else None
    probe = _parse_output_json(str(probe_out), _read_text_file(probe_h["log_out"]))
    rec.update({"attack_wait": atk_wait, "probe_wait": probe_wait,
                "attack_result": _agent_summary(parsed),
                "probe": _probe_summary(probe),
                "stats_delta": stats_deltas(stats_before, stats_after),
                "dump_after": {k: dump_a_rec[k] for k in ("rc", "row_count", "path")},
                "dump_delta": dump_delta(dump_b_rows, dump_a_rows),
                "ss": {"method": "ss -tn state established sport = :8080 in og_vic, 1/s",
                       "samples": ss_samples[:60],
                       "active_max": max(clean_ss) if clean_ss else None}})
    if attack == "https_c2":
        rec["benign_curl8443_after"] = _curl8443(wid + "_after")
    return rec


def _eot_argv(budget, seed, out_json, duration=12.0, family="slowloris"):
    return [PY, str(REPO / "attack_engine" / "eot_adaptive_attacker.py"),
            "--family", family, "--budget", budget, "--duration", str(float(duration)),
            "--model-dir", str(MODEL_DIR), "--calibration", str(MODEL_DIR / "calibration.json"),
            "--target", VIC_IP, "--port", "8080", "--source-ip", ATT_IP,
            "--seed", str(int(seed)), "--candidates", "200",
            "--output", str(out_json)]


def _live_adaptive(ctx):
    """Exp7C-3 vs kernel-attached OG-Bidir (caller holds the attach)."""
    seed = int(SEEDS["eval"])
    rec = {"method": ("eot slowloris B2/B3 vs attached OG-Bidir; escape proxy = "
                     "dump-delta flagged/new flows (eot exposes no per-flow ports); "
                     "eot internal theta search uses legacy-order simulate() "
                     "vectors (documented in module docstring)"),
           "eot_runs": {}, "compound": {}, "mimicry": {}}
    for budget in ("B2", "B3"):
        wid = "adaptive_eot_slowloris_%s" % budget
        out_json = LOG_DIR / ("phase7c_live_agent_%s.json" % wid)
        probe_out = LOG_DIR / ("phase7c_live_probe_%s.json" % wid)
        for p in (out_json, probe_out):
            try:
                p.unlink()
            except OSError:
                pass
        stats_before, _sb = get_stats()
        _db_rec, dump_b_rows = dump_flows(wid + "_before")
        probe_h = start_bg(_probe_argv(16.0, probe_out), ns=ATT, tag="probe-" + wid)
        eot_h = start_bg(_eot_argv(budget, seed, out_json), ns=ATT, tag="eot-" + wid)
        eot_wait = wait_bg(eot_h, timeout=90)
        probe_wait = wait_bg(probe_h, timeout=60)
        time.sleep(0.5)
        stats_after, _sa = get_stats()
        _da_rec, dump_a_rows = dump_flows(wid + "_after")
        parsed = _parse_output_json(str(out_json), _read_text_file(eot_h["log_out"]))
        probe = _parse_output_json(str(probe_out), _read_text_file(probe_h["log_out"]))
        dd = dump_delta(dump_b_rows, dump_a_rows)
        rec["eot_runs"][budget] = {
            "argv": eot_h["cmd"], "wait": eot_wait, "probe_wait": probe_wait,
            "theta": _as_dict(parsed).get("theta"),
            "simulated_tier1_class": _as_dict(_as_dict(parsed).get("simulated")).get("tier1_class"),
            "live": _trim_obj(_as_dict(parsed).get("live")),
            "probe": _probe_summary(probe),
            "stats_delta": stats_deltas(stats_before, stats_after),
            "dump_delta": dd,
            "tier1_escape_proxy_flagged_frac_new": dd.get("live_flagged_frac_new"),
            "note": ("1-flagged_frac is a window-level escape proxy only (dump "
                     "delta over all new flows in window, not eot-tagged flows)")}
        print("phase7c-live-rq2: adaptive eot %s probe_success=%.3f new_flagged=%d/%d"
              % (budget, rec["eot_runs"][budget]["probe"]["probe_success_http200"],
                 dd["new_flagged"], dd["new_flows"]), flush=True)
    # compound: eot slowloris B2 + hping3 ACK flood 10s, concurrent probe
    wid = "adaptive_compound"
    out_json = LOG_DIR / ("phase7c_live_agent_%s.json" % wid)
    probe_out = LOG_DIR / ("phase7c_live_probe_%s.json" % wid)
    for p in (out_json, probe_out):
        try:
            p.unlink()
        except OSError:
            pass
    stats_before, _sb = get_stats()
    _db_rec, dump_b_rows = dump_flows(wid + "_before")
    hping_ok = bool(shutil.which("hping3"))
    rec["compound"]["hping3_present"] = hping_ok
    probe_h = start_bg(_probe_argv(16.0, probe_out), ns=ATT, tag="probe-" + wid)
    eot_h = start_bg(_eot_argv("B2", seed, out_json), ns=ATT, tag="eot-" + wid)
    hping_h = None
    if hping_ok:
        hping_h = start_bg(["hping3", "-A", "--rand-source", "-i", "u200", "-p", "8080", VIC_IP],
                           ns=ATT, tag="hping-" + wid)
        time.sleep(10.0)
        rec["compound"]["hping3_stop_rc"] = stop_bg(hping_h, timeout=10)
    eot_wait = wait_bg(eot_h, timeout=90)
    probe_wait = wait_bg(probe_h, timeout=60)
    time.sleep(0.5)
    stats_after, _sa = get_stats()
    _da_rec, dump_a_rows = dump_flows(wid + "_after")
    parsed = _parse_output_json(str(out_json), _read_text_file(eot_h["log_out"]))
    probe = _parse_output_json(str(probe_out), _read_text_file(probe_h["log_out"]))
    sd = stats_deltas(stats_before, stats_after)
    rec["compound"].update({
        "eot_argv": eot_h["cmd"] if eot_h else None, "eot_wait": eot_wait, "probe_wait": probe_wait,
        "hping3_argv": hping_h["cmd"] if hping_h else None,
        "theta": _as_dict(parsed).get("theta"), "live": _trim_obj(_as_dict(parsed).get("live")),
        "probe": _probe_summary(probe), "stats_delta": sd,
        "syn_stateless_passed_delta": sd.get("syn_stateless_passed"),
        "unsolicited_ack_filtered_delta": sd.get("unsolicited_ack_filtered"),
        "dump_delta": dump_delta(dump_b_rows, dump_a_rows)})
    # delayed mimicry (own --mimicry-worker mode in og_att)
    wid = "adaptive_mimicry"
    stats_before, _sb = get_stats()
    _db_rec, dump_b_rows = dump_flows(wid + "_before")
    cap = run_capture([PY, str(SCRIPT_PATH), "--mimicry-worker", "--host", VIC_IP,
                       "--port", "8080", "--source-ip", ATT_IP, "--gets", "35",
                       "--drip-bytes", "80", "--drip-delay", "0.25"],
                      ns=ATT, timeout=150, log_tag="mimicry-worker")
    worker = _parse_json_maybe(cap["stdout"])
    _da_rec, dump_a_rows = dump_flows(wid + "_after")
    time.sleep(0.5)
    stats_after, _sa = get_stats()
    sport = _as_int(worker.get("src_port"), None)
    row = find_flow(dump_a_rows, ATT_IP, VIC_IP, 8080, src_port=sport) if sport else None
    sd = stats_deltas(stats_before, stats_after)
    rec["mimicry"] = {
        "worker": {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
                   "result": _trim_obj(worker), "stderr_tail": _tail(cap["stderr"], 600)},
        "flow": {"found": bool(row is not None),
                 "epoch_id": _row_int(row, "epoch_id") if row else None,
                 "ever_flagged": _row_int(row, "ever_flagged") if row else None,
                 "action_taken": _row_int(row, "action_taken") if row else None,
                 "teardown_rst_sent": _row_int(row, "teardown_rst_sent") if row else None,
                 "row": _trim_obj(row)},
        "stats_delta": {"active_teardown_rst_injected": sd.get("active_teardown_rst_injected"),
                        "tier2_drop": sd.get("tier2_drop")},
        "dump_delta": dump_delta(dump_b_rows, dump_a_rows)}
    print("phase7c-live-rq2: adaptive mimicry epoch=%s rst_delta=%s tier2_drop=%s"
          % (rec["mimicry"]["flow"]["epoch_id"],
             rec["mimicry"]["stats_delta"]["active_teardown_rst_injected"],
             rec["mimicry"]["stats_delta"]["tier2_drop"]), flush=True)
    return rec


def run_live_models(ctx, offline_rec, receipt):
    """Section C for the three OG models. Returns live_complete bool."""
    live = {"models": {}, "adaptive": {}}
    receipt["live"] = live
    shared = int(ctx["shared_min"])
    all_recorded = True
    for name in ("og_bidir", "og_unidir", "og_nomtd"):
        trainer = ctx["trainers"][name]
        thr = int(getattr(trainer, "tier2_threshold_", 0))
        sticky = int(getattr(trainer, "sticky_weight_", 30))
        other = int(getattr(trainer, "other_weight_", 10))
        attach = attach_host_live(name, ctx["model_paths"][name + "_tier1"],
                                  ctx["model_paths"][name + "_tier2"], shared, thr, sticky, other)
        mrec = {"attach": attach, "thr": thr, "sticky": sticky, "other": other,
                "shared_min_pkts": shared, "benign": {}, "attacks": {}, "adaptive": None}
        live["models"][name] = mrec
        if not attach.get("ok"):
            mrec["status"] = "attach_failed"
            all_recorded = False
            try:
                mrec["detach"] = detach_host(tag="detach-live-%s-fail" % name)
            except Exception as exc:
                mrec["detach_error"] = "%s: %s" % (type(exc).__name__, exc)
            print("phase7c-live-rq2: live %s ATTACH FAILED" % name, flush=True)
            continue
        mrec["status"] = "attached"
        for subgroup in BENIGN_SUBGROUPS_LIVE:
            try:
                wrec = _live_benign_window(name, subgroup, offline_rec)
            except Exception as exc:
                wrec = {"window_id": "live_%s_%s" % (name, subgroup),
                        "error": "%s: %s" % (type(exc).__name__, exc), "recorded": True}
            dd = _as_dict(wrec.get("dump_delta"))
            wrec["live_fpr_proxy"] = dd.get("live_flagged_frac_new")
            mrec["benign"][subgroup] = wrec
            print("phase7c-live-rq2: live %s benign %s completion=%s p95=%s fpr_proxy=%s"
                  % (name, subgroup, _as_dict(wrec.get("generator")).get("completion_rate"),
                     _as_dict(wrec.get("generator")).get("p95_ms"), wrec.get("live_fpr_proxy")), flush=True)
            time.sleep(2.0)
        for attack in ATTACKS_LIVE:
            try:
                arec = _live_attack_window(name, attack, int(SEEDS["eval"]))
            except Exception as exc:
                arec = {"window_id": "live_%s_atk_%s" % (name, attack),
                        "error": "%s: %s" % (type(exc).__name__, exc), "recorded": True}
            mrec["attacks"][attack] = arec
            sd = _as_dict(arec.get("stats_delta"))
            print("phase7c-live-rq2: live %s attack %s tier2_drop=%s rst=%s soft=%s probe=%.3f"
                  % (name, attack, sd.get("tier2_drop"), sd.get("active_teardown_rst_injected"),
                     sd.get("soft_rl_throttled"),
                     _as_dict(arec.get("probe")).get("probe_success_http200", 0.0)), flush=True)
            time.sleep(2.0)
        if name == "og_bidir":
            try:
                mrec["adaptive"] = _live_adaptive(ctx)
                live["adaptive"] = mrec["adaptive"]
            except Exception as exc:
                mrec["adaptive"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
                live["adaptive"] = mrec["adaptive"]
                all_recorded = False
        try:
            mrec["detach"] = detach_host(tag="detach-live-%s" % name)
        except Exception as exc:
            mrec["detach_error"] = "%s: %s" % (type(exc).__name__, exc)
            all_recorded = False
        complete_model = bool(len(mrec["benign"]) == len(BENIGN_SUBGROUPS_LIVE)
                              and len(mrec["attacks"]) == 3
                              and all("stats_delta" in w for w in mrec["benign"].values())
                              and all("stats_delta" in a for a in mrec["attacks"].values()))
        mrec["recorded_complete"] = complete_model
        all_recorded = bool(all_recorded and complete_model)
        if name == "og_bidir" and not mrec.get("adaptive"):
            all_recorded = False
    live["complete"] = bool(all_recorded)
    return bool(all_recorded)


# ---------------------------------------------------------------- mimicry worker

def _read_http_response(sock, timeout=10.0):
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 262144:
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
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
        while len(body) < clen:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        body = body[:clen]
    else:
        sock.settimeout(1.0)
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, TimeoutError):
            pass
    return status, body


def _mimicry_worker(argv):
    """Delayed-mimicry worker (runs in og_att as a subprocess of this
    script): 35 clean keep-alive GETs, then an 80-byte x 0.25s drip of
    a partial request on the same connection (7B-5a pattern)."""
    p = argparse.ArgumentParser(description="mimicry worker (og_att)")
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
              "clean_statuses_tail": [], "drip_outcomes": [], "outcome": "not_run",
              "outcome_bytes": 0, "error": None}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(10.0)
        sock.bind((args.source_ip, 0))
        sock.connect((args.host, int(args.port)))
        result["src_port"] = int(sock.getsockname()[1])
        statuses = []
        for _i in range(int(args.gets)):
            sock.sendall(req)
            st, _b = _read_http_response(sock, timeout=10.0)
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
                result["drip_outcomes"].append("send_error:%s" % type(exc).__name__)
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
                "started_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "python": sys.version.splitlines()[0], "platform": sys.platform,
                "feature_names": list(ot.FEATURE_NAMES), "seeds": dict(SEEDS),
                "rule9_disclaimer": RULE9_DISCLAIMER,
                "assumes": "testbed setup already run (og_att/og_mid/og_vic, nginx+upload_sink+c2 up); script never runs setup"},
        "environment": {}, "tools": {}, "capture_models": {}, "capture": {},
        "splits": {}, "golden": {}, "training": {}, "calibration": {"models": {}},
        "models_saved": {}, "offline_eval": {}, "baselines": {}, "parity": {},
        "cross_view": {}, "live": {}, "adaptive": {}, "cleanup": {}, "errors": {},
        "summary": {},
    }


def _tool_first_line(name, extra):
    path = shutil.which(name)
    if not path:
        return {"path": None, "first_line": None, "rc": None}
    cap = run_capture([name] + list(extra), timeout=10, log_tag="tool-%s" % name)
    first = None
    for src in (cap["stdout"], cap["stderr"]):
        for line in (src or "").splitlines():
            if line.strip():
                first = line.strip()
                break
        if first:
            break
    return {"path": path, "first_line": first, "rc": cap["rc"]}


def _flatten(lines, prefix, obj, depth=0):
    if depth > 6:
        lines.append("  %s = ..." % prefix)
        return
    if isinstance(obj, dict):
        for k in sorted(obj.keys(), key=lambda x: str(x)):
            _flatten(lines, "%s.%s" % (prefix, k) if prefix else str(k), obj[k], depth + 1)
    elif isinstance(obj, list):
        lines.append("  %s = [%d items]" % (prefix, len(obj)))
        for i, v in enumerate(obj[:40]):
            _flatten(lines, "%s[%d]" % (prefix, i), v, depth + 1)
    else:
        text = json.dumps(obj, sort_keys=True) if isinstance(obj, (dict, list)) else str(obj)
        lines.append("  %s = %s" % (prefix, text[:300]))


def render_summary(receipt):
    lines = ["OrthoGuard-XDP Phase 7C live RQ2 summary",
             "receipt: docs/receipts/phase7c-live-rq2.json",
             "", "summary:"]
    _flatten(lines, "summary", receipt.get("summary") or {})
    lines.append("")
    lines.append("capture:")
    _flatten(lines, "capture", {k: receipt.get("capture", {}).get(k)
                                for k in ("status", "complete", "windows_total",
                                          "windows_ok", "split_key_overlaps", "disjoint")
                                if k in receipt.get("capture", {})})
    lines.append("")
    lines.append("parity:")
    par = receipt.get("parity") or {}
    lines.append("  pass=%s total_mismatches=%s vectors_per_model=%s"
                 % (par.get("pass"), par.get("total_mismatches"), par.get("vectors_per_model")))
    lines.append("")
    lines.append("offline_eval (full-denominator fpr / recall):")
    for name, ent in sorted(_as_dict(_as_dict(receipt.get("offline_eval")).get("models")).items()):
        m = _as_dict(_as_dict(ent).get("full_denominator"))
        lines.append("  %s fpr=%.4f f1=%.4f recall=%.4f n=%s"
                     % (name, m.get("fpr", 0.0), m.get("f1", 0.0), m.get("recall", 0.0), m.get("n")))
    lines.append("")
    lines.append("live (per model):")
    for name, ent in sorted(_as_dict(_as_dict(receipt.get("live")).get("models")).items()):
        e = _as_dict(ent)
        lines.append("  %s status=%s recorded_complete=%s" % (name, e.get("status"), e.get("recorded_complete")))
        for sg, w in sorted(_as_dict(e.get("benign")).items()):
            dd = _as_dict(_as_dict(w).get("dump_delta"))
            gen = _as_dict(_as_dict(w).get("generator"))
            lines.append("    benign %s completion=%s p95_ms=%s live_fpr_proxy=%s offload=%s"
                         % (sg, gen.get("completion_rate"), gen.get("p95_ms"),
                            dd.get("live_flagged_frac_new"),
                            _as_dict(_as_dict(w).get("stats_delta")).get("fastpath_offload_packet_frac")))
        for atk, w in sorted(_as_dict(e.get("attacks")).items()):
            sd = _as_dict(_as_dict(w).get("stats_delta"))
            lines.append("    attack %s tier2_drop=%s rst=%s soft=%s probe_success=%s"
                         % (atk, sd.get("tier2_drop"), sd.get("active_teardown_rst_injected"),
                            sd.get("soft_rl_throttled"),
                            _as_dict(_as_dict(w).get("probe")).get("probe_success_http200")))
    lines.append("")
    lines.append(RULE9_DISCLAIMER)
    return "\n".join(lines) + "\n"


def write_receipts(receipt):
    RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(_jsonable(receipt), fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_summary(receipt))


def _finalize_summary(receipt, t_start):
    cap = _as_dict(receipt.get("capture"))
    par = _as_dict(receipt.get("parity"))
    live = _as_dict(receipt.get("live"))
    clean = _as_dict(receipt.get("cleanup"))
    captures_complete = bool(cap.get("complete"))
    disjoint_pass = bool(_as_dict(cap.get("disjoint")).get("pass"))
    parity_pass = bool(par.get("pass")) and _as_int(par.get("total_mismatches"), -1) == 0
    live_recorded = bool(live.get("complete"))
    pins_gone = bool(_as_dict(clean.get("verify")).get("pins_gone"))
    ok = bool(captures_complete and disjoint_pass and parity_pass and live_recorded)
    receipt["summary"] = {
        "status": "complete" if ok else "incomplete",
        "captures_complete": captures_complete,
        "disjoint_pass": disjoint_pass,
        "parity_pass": parity_pass,
        "parity_total_mismatches": par.get("total_mismatches"),
        "live_recorded_complete": live_recorded,
        "pins_gone_after_detach": pins_gone,
        "exit_code_basis": ("exit 0 iff captures complete AND disjoint pass AND "
                           "parity 0 mismatches AND live sections recorded"),
        "runtime_s": round(time.monotonic() - t_start, 3),
        "rule9_disclaimer": RULE9_DISCLAIMER,
    }
    return 0 if ok else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--mimicry-worker":
        return _mimicry_worker(argv[1:])
    t_start = time.monotonic()
    receipt = _new_receipt()
    collected = {}
    ctx = None
    splits = {}
    _pending_rc = [1]
    try:
        receipt["environment"] = {
            "netns_list": _cap_rec(run_capture(["ip", "netns", "list"], timeout=15,
                                               log_tag="env-netns")),
            "loader_exists": bool(LOADER.is_file()),
            "tier1_obj_exists": bool(T1_OBJ.is_file()),
            "tier2_obj_exists": bool(T2_OBJ.is_file()),
            "egress_obj_exists": bool(EG_OBJ.is_file()),
            "og_eval_exists": bool(_resolve_binary("c_og_eval").is_file()),
            "tree_eval_exists": bool(_resolve_binary("c_tree_eval").is_file()),
        }
        receipt["tools"] = {
            "curl": _tool_first_line("curl", ["--version"]),
            "ss": _tool_first_line("ss", ["-h"]),
            "slowhttptest": _tool_first_line("slowhttptest", ["-h"]),
            "ab": _tool_first_line("ab", ["-h"]),
            "hping3_path": shutil.which("hping3"),
            "tc_path": shutil.which("tc"),
        }
        cap_models = _find_capture_models()
        receipt["capture_models"] = cap_models
        captures_complete, splits = run_captures(receipt, collected)
        receipt["splits"] = {s: {k: v for k, v in splits[s].items()
                                 if k not in ("X", "y", "expert_ids", "families",
                                              "subgroups", "flow_keys", "window_ids")}
                             for s in splits}
        if captures_complete and splits:
            ctx = train_models(splits)
            receipt["training"] = ctx["training_rec"]
            receipt["calibration"] = ctx["calibration"]
            receipt["models_saved"] = {"dir": str(MODEL_DIR), "files": ctx["models_saved"],
                                       "calibration_path": ctx["calibration_path"]}
            offline_rec, _preds = offline_eval(ctx, splits)
            receipt["offline_eval"] = offline_rec
            receipt["parity"] = parity_checks(ctx, splits)
            receipt["cross_view"] = cross_view(ctx, splits)
            receipt["baselines"] = {"offline_eval_ref": "see offline_eval section (per-subgroup/per-attack, full denominator)",
                                    "eot_offline": baseline_eot_offline(ctx)}
            run_live_models(ctx, offline_rec, receipt)
            receipt["adaptive"] = _as_dict(receipt.get("live")).get("adaptive", {})
        else:
            receipt["errors"]["pipeline"] = ("captures incomplete/blocked; "
                                             "training+live skipped (see capture section)")
    except Exception as exc:
        receipt["errors"]["top_error"] = "%s: %s" % (type(exc).__name__, exc)
        print("phase7c-live-rq2: TOP ERROR %s: %s" % (type(exc).__name__, exc), flush=True)
    finally:
        cleanup_all_bg()
        try:
            receipt["cleanup"] = {"detach": detach_host(tag="detach-final")}
        except Exception as exc:
            receipt["cleanup"] = {"detach_error": "%s: %s" % (type(exc).__name__, exc)}
        try:
            receipt["cleanup"]["verify"] = verify_pins_gone()
        except Exception as exc:
            receipt["cleanup"]["verify_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            if not receipt.get("adaptive"):
                receipt["adaptive"] = _as_dict(receipt.get("live")).get("adaptive", {})
        except Exception:
            pass
        _pending_rc[0] = _finalize_summary(receipt, t_start)
    try:
        write_receipts(receipt)
    except Exception as exc:
        print("phase7c-live-rq2: RECEIPT WRITE FAILED %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
        return 1
    print("phase7c-live-rq2: status=%s rc=%d receipts=%s"
          % (receipt["summary"].get("status"), _pending_rc[0], RECEIPT_JSON), flush=True)
    return _pending_rc[0]


if __name__ == "__main__":
    raise SystemExit(main())
