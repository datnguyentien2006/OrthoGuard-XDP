#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7E RQ4 evaluator (Track B, Brief T1).

Run AFTER testbed/setup_testbed.sh has been run by the primary agent
(og_att/og_vic up, nginx victim up in og_vic) and after the data-plane
objects are built (data_plane/og_loader, xdp_pass_noop.bpf.o,
vanilla_xdp.bpf.o, orthoguard_tier1.bpf.o, orthoguard_tier2.bpf.o,
orthoguard_egress_tc.bpf.o). This script NEVER runs setup itself and
never mutates the testbed topology; it only loads/attaches/detaches
XDP/TC programs on veth_vic in og_vic, runs loader benches, runs
benign load from og_att, and runs the continual-learner CLI under
taskset. Every subprocess is timeout-bounded and its full output goes
to /tmp/og_testbed/phase7e_*.log (concise stdout prints only).

Sections:
A. Kernel bench (5 trials x repeats=100000 unless noted):
   - noop: legacy loader bench (no --model flag exists for it).
   - vanilla / advtrain: legacy loader bench on vanilla_xdp.bpf.o
     with --model models/phase7d1_live/vanilla.csv /
     advtrain.csv (CLI learned from og_cmd_bench in og_loader.c:
     bench <obj> [--model csv] [--repeats N]).
   - OG-Fast / OG-Slow: loader og-bench <tier1_obj> <tier2_obj>
     --tier1-model/--tier2-model/--mode fast_pass|slow_tier2
     --repeats, seeded from a pool row when one is found
     (--input-flows with loader-recognised headers + --seed-* flags;
     rq6 seed-selection pattern). Models are the promoted
     models/phase7d2/tier1.csv+tier2.csv when both exist, else the
     phase7d1_live og_bidir pair (recorded). tier2_execs_median is
     recorded honestly (never asserted to be 0 for the fast path).
   - Egress TC bench attempt: one legacy-bench trial and one
     og-bench trial on orthoguard_egress_tc.bpf.o; failure records
     tc_bench_supported=false without failing the suite, with the
     egress verifier count taken from this run's attach (falling
     back to a recorded attach-receipt scan).
   - Effective latency L_eff = r*L_fast + (1-r)*L_slow for
     r in {0.4135 http2, 0.2595 pcap_evaluated, 0.0192 mixed_normal}
     (brief-prescribed fractions) using measured kernel medians.
   - Verifier counts: one fresh og-attach-host (phase7d1_live
     OG-Bidir) for tier1/tier2/egress_tc, one og-attach-vanilla-host
     for vanilla, noop from its bench trials; detach after each.
B. Memory audit (computed in-script from on-disk headers/sources):
   struct sizes scraped from _Static_assert sizeof checks and
   VERIFIED against the brief's expected values (recorded per
   struct, never trusted blindly); map capacities scraped from
   max_entries expressions over #defines; per-map bytes =
   entries * (key_bytes + value_bytes), PERCPU maps additionally
   x os.cpu_count(), ringbuf total = its byte capacity. LRU hash
   kernel bookkeeping overhead is excluded (documented in receipt).
   OG maps deduped by name across tier1/tier2/egress objects (shared
   pinned maps counted once in the OG union total; per-file totals
   and skipped duplicates are also recorded).
C. CPU isolation (12s per condition, OG-Bidir enforced attach with
   phase7d1_live og_bidir models, tcp-action 2 / tls-action 3):
   live_multi_benign mixed load from og_att in every condition;
   idle = no control-plane (CP) process; pinned = continual_learner
   retrain loop under taskset -c 12-15; unpinned = same loop under
   taskset -c 0-15. CP uses tiny synthetic ROW_FIELDS CSVs written
   by this script under /tmp/og_testbed/phase7e_cp/ (seeded RNG).
   Detach in finally-equivalent cleanup + pins-gone verification.

Receipts: docs/receipts/phase7e-rq4-eval.json (dict-only top-level
values) + docs/receipts/phase7e-rq4-summary.txt, written on failure
paths too. Exit 0 iff every section is recorded, every required
criteria field is present (keys exist), cleanup pins are gone, and
no fatal top-level error occurred; individual criteria may still be
False (recorded in status=complete_with_recorded_failures in that
case -- see criteria_method in the receipt summary).

Reuse decision: experiments/run_phase7d2_rq3.py is main-guarded and
importable (it importlib-loads run_phase7c_live_rq2.py), but this
script copies minimal helpers instead (run_capture / start_bg /
get_stats / detach_host / verify_pins_gone / ns-resolution semantics
copied from run_phase7c_live_rq2.py) to avoid dragging the
rq2/7d2 import chain into a bench script. Bench and CP patterns
mirror experiments/run_phase6_rq4.py (bench_trials, seed selection,
cp loop with /usr/bin/time -v peak RSS). Authoring-time check:
py_compile only (this script is never executed by its author).

Rule 9: WSL2 veth/NetNS with generic SKB-mode XDP+TC on veth_vic;
no line-rate or native-XDP claim is made from these results.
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
import traceback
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
PY = VENV_PY if os.path.exists(VENV_PY) else sys.executable
LOADER = REPO / "data_plane" / "og_loader"
DATA_PLANE = REPO / "data_plane"
NOOP_OBJ = DATA_PLANE / "xdp_pass_noop.bpf.o"
VANILLA_OBJ = DATA_PLANE / "vanilla_xdp.bpf.o"
TIER1_OBJ = DATA_PLANE / "orthoguard_tier1.bpf.o"
TIER2_OBJ = DATA_PLANE / "orthoguard_tier2.bpf.o"
EGRESS_OBJ = DATA_PLANE / "orthoguard_egress_tc.bpf.o"
OG_COMMON_H = DATA_PLANE / "og_common.h"
COMMON_DEFS_H = DATA_PLANE / "common_defs.h"
TIER1_C = DATA_PLANE / "orthoguard_tier1.bpf.c"
TIER2_C = DATA_PLANE / "orthoguard_tier2.bpf.c"
EGRESS_C = DATA_PLANE / "orthoguard_egress_tc.bpf.c"
VANILLA_C = DATA_PLANE / "vanilla_xdp.bpf.c"

MODELS_7D1 = REPO / "models" / "phase7d1_live"
MODELS_7D2 = REPO / "models" / "phase7d2"
VANILLA_CSV = MODELS_7D1 / "vanilla.csv"
ADVTRAIN_CSV = MODELS_7D1 / "advtrain.csv"
OG_BIDIR_T1 = MODELS_7D1 / "og_bidir_tier1.csv"
OG_BIDIR_T2 = MODELS_7D1 / "og_bidir_tier2.csv"
OG_BIDIR_CAL = MODELS_7D1 / "calibration.json"
PROM_T1 = MODELS_7D2 / "tier1.csv"
PROM_T2 = MODELS_7D2 / "tier2.csv"
PROM_CAL = MODELS_7D2 / "calibration.json"
POOL_CANDIDATES = [REPO / "models" / "phase5b" / "replay_pool.csv",
                   REPO / "models" / "phase5b" / "golden_pool.csv"]

RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7e-rq4-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7e-rq4-summary.txt"
LOG_DIR = Path("/tmp/og_testbed")
CP_DIR = LOG_DIR / "phase7e_cp"
PIN_DIR = "/sys/fs/bpf/og_host"
ATT = "og_att"
VIC = "og_vic"
VIC_IF = "veth_vic"
ATT_IP = "10.10.1.2"
ATT_IP2 = "10.10.1.3"
VIC_IP = "10.10.2.2"

BENCH_REPEATS = 100000
BENCH_TRIALS = 5
BENCH_TIMEOUT_S = 120
EGRESS_BENCH_REPEATS = 1000
CONDITION_S = 12
CP_ITER_TIMEOUT_S = 60
CP_MAX_ITERS = 200
CP_SEED = 42
PINNED_TASKSET = ["taskset", "-c", "12-15"]
UNPINNED_TASKSET = ["taskset", "-c", "0-15"]
EFF_REGIMES = (("http2", 0.4135), ("pcap_evaluated", 0.2595),
               ("mixed_normal", 0.0192))
# Loader-recognised --input-flows headers (og_parse_input_flows_csv).
LOADER_FLOW_HEADERS = [
    "pkt_count", "byte_count", "mean_pkt_len", "min_pkt_len",
    "max_pkt_len", "duration_us", "mean_iat_us", "min_iat_us",
    "max_iat_us", "syn_cnt", "psh_cnt", "ack_cnt", "pkt_len_span",
    "iat_span_us", "small_pkt_cnt", "srv_pkts", "srv_bytes",
    "asym_ratio_x100"]
STATS_DELTA_KEYS = ["tier2_drop", "tier1_fast_drop", "tier2_execs",
                    "tier1_fast_pass", "rx_pkts"]
RULE9_DISCLAIMER = ("Environment disclaimer (Rule 9): results were "
                   "obtained under WSL2 using veth/NetNS with generic "
                   "SKB-mode XDP+TC on veth_vic in og_vic; no "
                   "line-rate or native-XDP claim is made.")

_BG = []
_LOG_LOCK = threading.Lock()
_NS_PREFIX = {}


# ------------------------------------------------------------------ small helpers

def _as_int(v, default=0):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _as_float(v, default=None):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _as_dict(v):
    return v if isinstance(v, dict) else {}


def _tail(text, n=1000):
    t = str(text or "")
    return t[-int(n):] if len(t) > int(n) else t


def _fmt(v):
    return "-" if v is None else str(v)


def _json_default(o):
    if isinstance(o, Path):
        return str(o)
    item = getattr(o, "item", None)
    if callable(item):
        try:
            return item()
        except Exception:
            pass
    return str(o)


def _sha256_file(path):
    h = __import__("hashlib").sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def parse_json_lastline(text):
    for ln in reversed([x.strip() for x in (text or "").splitlines()
                        if x.strip()]):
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


def load_json_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh), None
    except Exception as exc:
        return {}, "%s: %s" % (type(exc).__name__, exc)


def load_bidir_calibration(path):
    data, err = load_json_file(path)
    cfg = _as_dict(_as_dict(data).get("bidir")) or _as_dict(data)
    return {"tier2_vote_threshold": _as_int(
                cfg.get("tier2_vote_threshold", 0)),
            "sticky_weight": _as_int(cfg.get(
                "sticky_weight", cfg.get("sticky_weight_x10", 30)), 30),
            "sticky_weight_x10": _as_int(
                cfg.get("sticky_weight_x10", 30), 30),
            "other_weight": _as_int(cfg.get("other_weight", 10), 10),
            "min_pkts_to_eval": _as_int(
                cfg.get("min_pkts_to_eval", 4), 4),
            "raw": cfg, "load_error": err}


# ------------------------------------------------------------------ logging / subprocess (copied rq2 semantics)

def _log_path(tag):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(tag or "cmd"))[:80]
    return LOG_DIR / ("phase7e_%s.log" % safe)


def _log_append(tag, text):
    try:
        with _LOG_LOCK:
            with open(_log_path(tag), "a", encoding="utf-8",
                      errors="replace") as fh:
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
        res = subprocess.run(["ip", "netns", "pids", ns],
                             capture_output=True, text=True, timeout=15)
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
            raise RuntimeError("cannot resolve netns %s (no pid, no %s "
                               "file)" % (ns, "/var/run/netns/" + ns))
        prefix = ["nsenter", "--net=" + nsfile, "--"]
    _NS_PREFIX[ns] = prefix
    return list(prefix)


def run_capture(cmd, ns=None, timeout=120, log_tag="cmd", workdir=None):
    """Timeout-bounded subprocess; full output -> phase7e_*.log."""
    full = ns_prefix(ns) + [str(c) for c in cmd]
    rec = {"rc": None, "timeout": False, "stdout": "", "stderr": "",
           "argv": full, "log": str(_log_path(log_tag))}
    _log_append(log_tag, "$ %s (ns=%s timeout=%s)"
                % (" ".join(full), ns, timeout))
    try:
        res = subprocess.run(full, capture_output=True, text=True,
                             errors="replace", timeout=int(timeout),
                             cwd=workdir)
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
                % (rec["rc"], rec["timeout"], rec["stdout"],
                   rec["stderr"]))
    return rec


def _cap_rec(cap, out_n=1000, err_n=2000):
    return {"argv": cap.get("argv"), "rc": cap.get("rc"),
            "timeout": cap.get("timeout"), "log": cap.get("log"),
            "stdout_tail": _tail(cap.get("stdout", ""), out_n),
            "stderr_tail": _tail(cap.get("stderr", ""), err_n)}


def start_bg(cmd, ns=None, tag="bg"):
    full = ns_prefix(ns) + [str(c) for c in cmd]
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(tag or "bg"))[:80]
    out_path = LOG_DIR / ("phase7e_%s.out.log" % safe)
    err_path = LOG_DIR / ("phase7e_%s.err.log" % safe)
    out_fh = open(out_path, "w", encoding="utf-8", errors="replace")
    err_fh = open(err_path, "w", encoding="utf-8", errors="replace")
    _log_append(tag, "$ %s (ns=%s, bg)" % (" ".join(full), ns))
    proc = subprocess.Popen(full, stdout=out_fh, stderr=err_fh, text=True,
                            start_new_session=True)
    handle = {"proc": proc, "cmd": full, "tag": tag,
              "_files": [out_fh, err_fh], "log_out": str(out_path),
              "log_err": str(err_path)}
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


def loader_cap(args, timeout=60, log_tag="loader"):
    return run_capture([str(LOADER)] + [str(a) for a in args],
                       timeout=timeout, log_tag=log_tag)


def get_stats():
    cap = loader_cap(["og-stats", PIN_DIR], timeout=30,
                     log_tag="og-stats")
    parsed = _parse_json_maybe(cap["stdout"])
    if "_parse_error" in parsed:
        return {}, {"argv": cap["argv"], "rc": cap["rc"],
                    "timeout": cap["timeout"],
                    "parse_error": parsed["_parse_error"],
                    "stderr_tail": _tail(cap["stderr"], 800)}
    return parsed, {"argv": cap["argv"], "rc": cap["rc"],
                    "timeout": cap["timeout"]}


def detach_host(tag="detach-host"):
    cap = run_capture([str(LOADER), "og-detach-host", VIC_IF, PIN_DIR,
                       "--netns", VIC], timeout=40, log_tag=tag)
    return {"operations": [{"argv": cap["argv"], "rc": cap["rc"],
                            "timeout": cap["timeout"],
                            "log": cap.get("log"),
                            "json": _parse_json_maybe(cap["stdout"]),
                            "stderr_tail": _tail(cap["stderr"], 1000)}]}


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
    tcap = run_capture(["tc", "filter", "show", "dev", VIC_IF, "egress"],
                       ns=VIC, timeout=15, log_tag="verify-tc")
    out["tc_filter_show_og_vic"] = {
        "argv": tcap["argv"], "rc": tcap["rc"],
        "stdout": (tcap["stdout"] or "")[:600],
        "stdout_empty": bool(not (tcap["stdout"] or "").strip())}
    xcap = run_capture(["ip", "-details", "link", "show", "dev", VIC_IF],
                       ns=VIC, timeout=15, log_tag="verify-xdp")
    xout = (xcap["stdout"] or "")
    out["xdp_after_detach_og_vic"] = {
        "argv": xcap["argv"], "rc": xcap["rc"],
        "has_xdp_prog": bool(re.search(
            r"\bxdp\b[^\n]*prog|prog[^\n]*\bxdp\b", xout, re.I)),
        "stdout_tail": _tail(xout, 800)}
    out["pins_gone"] = bool(out.get("pins_gone")
                            and out["tc_filter_show_og_vic"]["stdout_empty"]
                            and not out["xdp_after_detach_og_vic"]
                            ["has_xdp_prog"])
    return out


# ------------------------------------------------------------------ attach helpers

def _og_attach_argv(cal):
    return [str(LOADER), "og-attach-host", VIC_IF, str(TIER1_OBJ),
            str(TIER2_OBJ), str(EGRESS_OBJ), PIN_DIR, "--netns", VIC,
            "--enforce", "1", "--bidir", "1",
            "--min-pkts", str(_as_int(cal.get("min_pkts_to_eval", 4), 4)),
            "--tier1-model", str(OG_BIDIR_T1),
            "--tier2-model", str(OG_BIDIR_T2),
            "--victim-ip", VIC_IP,
            "--ringbuf", "1", "--rate", "300", "--burst", "32",
            "--cooldown-ms", "5000",
            "--tier2-threshold", str(_as_int(
                cal.get("tier2_vote_threshold", 0))),
            "--sticky-weight", str(_as_int(cal.get("sticky_weight", 30), 30)),
            "--other-weight", str(_as_int(cal.get("other_weight", 10), 10)),
            "--tcp-action", "2", "--tls-action", "3", "--tls-port", "8443",
            "--soft-rl-pps", "20", "--soft-rl-burst", "10",
            "--audit-mask", "31", "--quarantine-s", "30",
            "--subnet-rate", "200", "--subnet-burst", "100",
            "--syn-gate", "1", "--unsol-ack", "1"]


def _vanilla_attach_argv(cal):
    return [str(LOADER), "og-attach-vanilla-host", VIC_IF,
            str(VANILLA_OBJ), str(EGRESS_OBJ), PIN_DIR, "--netns", VIC,
            "--enforce", "1", "--bidir", "1",
            "--min-pkts", str(_as_int(cal.get("min_pkts_to_eval", 4), 4)),
            "--model", str(VANILLA_CSV), "--victim-ip", VIC_IP,
            "--tcp-action", "2", "--tls-action", "3", "--tls-port", "8443"]


def _parse_attach(cap):
    aj = _parse_json_maybe(cap["stdout"])
    vc = {}
    for key in ("tier1", "tier2", "egress_tc", "vanilla"):
        prog = aj.get(key) if isinstance(aj, dict) else None
        vc[key] = (prog.get("verifier_processed_insns")
                   if isinstance(prog, dict) else None)
    return {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
            "log": cap.get("log"),
            "tc_attached": aj.get("tc_attached") if isinstance(aj, dict)
            else None,
            "verifier_counts": vc, "json": aj,
            "stdout_tail": _tail(cap["stdout"], 800),
            "stderr_tail": _tail(cap["stderr"], 1500)}


def _prog_entry(parsed, key, source):
    prog = _as_dict(_as_dict(parsed).get(key))
    return {"verifier_processed_insns": prog.get(
                "verifier_processed_insns"),
            "nr_prog_insns": prog.get("nr_prog_insns"),
            "jited_prog_len": prog.get("jited_prog_len"),
            "xlated_prog_len": prog.get("xlated_prog_len"),
            "source": source}


def _find_egress_verifier_in_receipts():
    """Fallback egress verifier count from prior attach receipts on
    disk (recursive search for an egress_tc verifier_processed_insns
    integer); recorded with its source path, never hardcoded."""
    names = ("phase7d2-rq3-eval.json", "phase7c-live-rq2.json")

    def walk(node):
        if isinstance(node, dict):
            eg = node.get("egress_tc")
            if isinstance(eg, dict) and isinstance(
                    eg.get("verifier_processed_insns"), int):
                return int(eg["verifier_processed_insns"])
            for v in node.values():
                got = walk(v)
                if got is not None:
                    return got
        elif isinstance(node, list):
            for v in node:
                got = walk(v)
                if got is not None:
                    return got
        return None

    for name in names:
        path = REPO / "docs" / "receipts" / name
        if not path.exists():
            continue
        data, err = load_json_file(path)
        if err:
            continue
        got = walk(data)
        if got is not None:
            return {"value": got, "source": str(path)}
    return {"value": None, "source": None}


# ------------------------------------------------------------------ bench (Section A)

def bench_trials(cmd, trials=BENCH_TRIALS, timeout=BENCH_TIMEOUT_S,
                 log_tag="bench"):
    kernel_vals, wall_vals, parsed, rcs, timeouts = [], [], [], [], []
    fast_vals, t2_vals, ver_vals, nr_vals = [], [], [], []
    for ti in range(int(trials)):
        res = run_capture(cmd, timeout=int(timeout),
                          log_tag="%s-%d" % (log_tag, ti))
        rcs.append(int(res["rc"]) if res["rc"] is not None else -1)
        timeouts.append(bool(res["timeout"]))
        try:
            obj = parse_json_lastline(res["stdout"])
        except ValueError as exc:
            obj = {"_parse_error": str(exc),
                   "_stdout_tail": _tail(res["stdout"], 1000),
                   "_stderr_tail": _tail(res["stderr"], 2000)}
        parsed.append(obj)
        kv = obj.get("kernel_duration_ns_per_pkt")
        kernel_vals.append(_as_float(kv) if kv is not None else None)
        wv = obj.get("wall_ns_per_pkt")
        if wv is None:
            wv = obj.get("duration_ns_per_pkt")
        wall_vals.append(_as_float(wv) if wv is not None else None)
        if isinstance(obj.get("verifier_processed_insns"), int):
            ver_vals.append(int(obj["verifier_processed_insns"]))
        if isinstance(obj.get("nr_prog_insns"), int):
            nr_vals.append(int(obj["nr_prog_insns"]))
        if "tier1_fast_pass" in obj:
            fast_vals.append(_as_int(obj.get("tier1_fast_pass")))
        if "tier2_execs" in obj:
            t2_vals.append(_as_int(obj.get("tier2_execs")))
    kmed, kiqr, kvals = median_iqr(kernel_vals)
    wmed, wiqr, wvals = median_iqr(wall_vals)
    fmed, _fi, _fv = median_iqr([float(v) for v in fast_vals])
    tmed, _ti, _tv = median_iqr([float(v) for v in t2_vals])
    return {"trials": parsed, "rcs": rcs, "timeouts": timeouts,
            "kernel_median_ns": kmed, "kernel_iqr_ns": kiqr,
            "kernel_trials_ns": kvals,
            "wall_median_ns": wmed, "wall_iqr_ns": wiqr,
            "wall_trials_ns": wvals,
            "tier1_fast_pass_trials": fast_vals,
            "tier1_fast_pass_median": fmed,
            "tier2_execs_trials": t2_vals,
            "tier2_execs_median": tmed,
            "verifier_processed_insns_trials": ver_vals,
            "nr_prog_insns_trials": nr_vals,
            "repeats": BENCH_REPEATS, "n_trials": int(trials)}


def _empty_bench(cmd, error):
    return {"trials": [], "rcs": [], "timeouts": [],
            "kernel_median_ns": None, "kernel_iqr_ns": None,
            "kernel_trials_ns": [], "wall_median_ns": None,
            "wall_iqr_ns": None, "wall_trials_ns": [],
            "tier1_fast_pass_trials": [], "tier1_fast_pass_median": None,
            "tier2_execs_trials": [], "tier2_execs_median": None,
            "verifier_processed_insns_trials": [], "nr_prog_insns_trials": [],
            "repeats": BENCH_REPEATS, "n_trials": BENCH_TRIALS,
            "cmd": [str(c) for c in cmd], "error": error}


def safe_bench(cmd, log_tag="bench"):
    try:
        result = bench_trials(cmd, log_tag=log_tag)
    except Exception as exc:
        result = _empty_bench(cmd, "%s: %s" % (type(exc).__name__, exc))
    result["cmd"] = [str(c) for c in cmd]
    return result


def find_seed(pool, tier1_nodes, min_pkts, want_label, want_t1):
    """rq6 pattern: first pool row (pool order) with label gate,
    legacy pkt_count (X[:,0]) >= min_pkts, and the wanted in-memory
    tier1 class. Legacy index mapping documented in receipt."""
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
    raw_len = int(X[idx, 2])
    used_len = min(1500, max(54, raw_len))
    return {"seed_row_found": True, "seed_row_index": int(idx),
            "seed_source": source_label,
            "seed_pkt_count": int(X[idx, 0]),
            "seed_srv_pkts": int(X[idx, 15]),
            "seed_srv_bytes": int(X[idx, 16]),
            "seed_mean_pkt_len_raw": raw_len,
            "seed_pkt_len_used": int(used_len),
            "seed_expert_id": int(experts[idx]),
            "seed_label": int(y[idx]),
            "seed_family": str(fams[idx]) if idx < len(fams) else ""}


def write_seed_csv(pool, idx, kind):
    """Single-row seed CSV with loader-recognised headers."""
    CP_DIR.mkdir(parents=True, exist_ok=True)
    path = CP_DIR / ("bench_seed_%s.csv" % kind)
    X = np.asarray(pool.get("X"))
    y = np.asarray(pool.get("y")).reshape(-1)
    experts = np.asarray(pool.get("expert_ids")).reshape(-1)
    fams = list(pool.get("families") or [])
    keys = list(pool.get("flow_keys") or [])
    fk = keys[idx] if idx < len(keys) else ("", 0, "", 0, 0)
    header = (list(LOADER_FLOW_HEADERS)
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


def select_promoted_models():
    exists = {"phase7d2_tier1": bool(PROM_T1.exists()),
              "phase7d2_tier2": bool(PROM_T2.exists()),
              "phase7d1_bidir_tier1": bool(OG_BIDIR_T1.exists()),
              "phase7d1_bidir_tier2": bool(OG_BIDIR_T2.exists())}
    if exists["phase7d2_tier1"] and exists["phase7d2_tier2"]:
        return {"source": "models/phase7d2_promoted",
                "tier1_csv": str(PROM_T1), "tier2_csv": str(PROM_T2),
                "calibration_json": str(PROM_CAL), "exists": exists}
    return {"source": "models/phase7d1_live_og_bidir_fallback",
            "tier1_csv": str(OG_BIDIR_T1), "tier2_csv": str(OG_BIDIR_T2),
            "calibration_json": str(OG_BIDIR_CAL), "exists": exists}


def run_egress_bench_attempt(promoted):
    attempts = []
    legacy_cmd = [str(LOADER), "bench", str(EGRESS_OBJ), "--repeats",
                  str(EGRESS_BENCH_REPEATS)]
    cap = run_capture(legacy_cmd, timeout=60,
                      log_tag="bench-egress-legacy")
    parsed = _parse_json_maybe(cap["stdout"])
    attempts.append({"kind": "legacy_bench_single_object",
                     "argv": cap["argv"], "rc": cap["rc"],
                     "timeout": cap["timeout"], "log": cap.get("log"),
                     "json": parsed,
                     "stderr_tail": _tail(cap["stderr"], 1200)})
    og_cmd = [str(LOADER), "og-bench", str(EGRESS_OBJ), str(TIER2_OBJ),
              "--tier2-model", str(promoted.get("tier2_csv")),
              "--repeats", str(EGRESS_BENCH_REPEATS)]
    cap2 = run_capture(og_cmd, timeout=60, log_tag="bench-egress-ogbench")
    parsed2 = _parse_json_maybe(cap2["stdout"])
    attempts.append({"kind": "og_bench_egress_as_tier1",
                     "argv": cap2["argv"], "rc": cap2["rc"],
                     "timeout": cap2["timeout"], "log": cap2.get("log"),
                     "json": parsed2,
                     "stderr_tail": _tail(cap2["stderr"], 1200)})
    supported = False
    for att in attempts:
        js = _as_dict(att.get("json"))
        if att.get("rc") == 0 and "kernel_duration_ns_per_pkt" in js:
            supported = True
    return {
        "attempts": attempts,
        "tc_bench_supported": bool(supported),
        "verifier_processed_insns": None,
        "verifier_source": None,
        "note": ("og-bench requires <tier1_obj> <tier2_obj> XDP objects "
                 "(og_loader.c og_cmd_og_bench); the egress TC object "
                 "is attempted as tier1 and via legacy single-object "
                 "bench. Failure records tc_bench_supported=false "
                 "without failing the suite; the verifier count is "
                 "backfilled from this run's attach (fallback: "
                 "attach-receipt scan).")}


def run_bench_suite(promoted, min_pkts):
    bench = {}
    bench["noop"] = safe_bench(
        [str(LOADER), "bench", str(NOOP_OBJ), "--repeats",
         str(BENCH_REPEATS)], log_tag="bench-noop")
    bench["vanilla"] = safe_bench(
        [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
         str(VANILLA_CSV), "--repeats", str(BENCH_REPEATS)],
        log_tag="bench-vanilla")
    bench["vanilla"]["model_csv"] = str(VANILLA_CSV)
    bench["vanilla"]["bench_cli"] = "legacy bench <obj> --model <csv>"
    bench["advtrain"] = safe_bench(
        [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
         str(ADVTRAIN_CSV), "--repeats", str(BENCH_REPEATS)],
        log_tag="bench-advtrain")
    bench["advtrain"]["model_csv"] = str(ADVTRAIN_CSV)
    bench["advtrain"]["bench_cli"] = "legacy bench <obj> --model <csv>"
    bench["promoted_models"] = promoted
    seed_selection = {"min_pkts_used": int(min_pkts),
                      "pool_candidates": [str(p) for p in POOL_CANDIDATES],
                      "pool_existing": [str(p) for p in POOL_CANDIDATES
                                        if p.exists()],
                      "method": ("first row (pool order) with "
                                 "label/pkt_count(X[:,0]) gates and "
                                 "ot.eval_tier1_nodes(promoted tier1)=="
                                 "0 (fast, label 0) / 2 (slow, label 1); "
                                 "seed flags from legacy pool indices "
                                 "X0 pkt_count, X15 srv_pkts, X16 "
                                 "srv_bytes, X2 mean_pkt_len clamped "
                                 "[54,1500] (rq6 pattern)")}
    fast_meta = {"seed_row_found": False, "seed_row_index": None}
    slow_meta = {"seed_row_found": False, "seed_row_index": None}
    try:
        tier1_nodes = ot.load_tier1_nodes(str(promoted["tier1_csv"]))
        replay_path = POOL_CANDIDATES[0]
        golden_path = POOL_CANDIDATES[1]
        replay_pool = cl.read_rows_csv(str(replay_path))
        fast_pool, fast_source = replay_pool, str(replay_path)
        fast_idx = find_seed(replay_pool, tier1_nodes, min_pkts, 0, 0)
        if fast_idx is None and golden_path.exists():
            golden_pool = cl.read_rows_csv(str(golden_path))
            g_idx = find_seed(golden_pool, tier1_nodes, min_pkts, 0, 0)
            if g_idx is not None:
                fast_pool, fast_source, fast_idx = (
                    golden_pool, str(golden_path), g_idx)
        slow_idx = find_seed(replay_pool, tier1_nodes, min_pkts, 1, 2)
        fast_meta = seed_meta(fast_pool, fast_idx, fast_source)
        slow_meta = seed_meta(replay_pool, slow_idx, str(replay_path))

        def og_bench_seeded(mode, kind, pool, idx, meta):
            cmd = [str(LOADER), "og-bench", str(TIER1_OBJ),
                   str(TIER2_OBJ), "--tier1-model",
                   str(promoted["tier1_csv"]), "--tier2-model",
                   str(promoted["tier2_csv"]), "--mode", mode,
                   "--repeats", str(BENCH_REPEATS)]
            if idx is None:
                meta = dict(meta)
                meta["input_flows_note"] = (
                    "no seed row found; og-bench run without "
                    "--input-flows/seed flags (loader default profile)")
                result = safe_bench(cmd, log_tag="bench-og-%s" % kind)
            else:
                input_flows = str(write_seed_csv(pool, idx, kind))
                cmd += ["--input-flows", input_flows,
                        "--seed-pkt-count", str(meta["seed_pkt_count"]),
                        "--seed-srv-pkts", str(meta["seed_srv_pkts"]),
                        "--seed-srv-bytes", str(meta["seed_srv_bytes"]),
                        "--seed-pkt-len", str(meta["seed_pkt_len_used"])]
                result = safe_bench(cmd, log_tag="bench-og-%s" % kind)
                result["input_flows"] = input_flows
            result.update(meta)
            result["bench_mode"] = mode
            return result

        bench["og_fast"] = og_bench_seeded("fast_pass", "fast",
                                           fast_pool, fast_idx, fast_meta)
        bench["og_slow"] = og_bench_seeded("slow_tier2", "slow",
                                           replay_pool, slow_idx, slow_meta)
        fmed = bench["og_fast"].get("tier2_execs_median")
        bench["og_fast"]["check_tier2_execs_equals_zero"] = (
            None if fmed is None else bool(fmed == 0))
        bench["og_fast"]["check_note"] = (
            "recorded honestly; NOT asserted zero (brief T1)")
        smed = bench["og_slow"].get("tier2_execs_median")
        bench["og_slow"]["check_tier2_execs_equals_repeats"] = (
            None if smed is None else bool(smed == BENCH_REPEATS))
    except Exception as exc:
        err = "%s: %s" % (type(exc).__name__, exc)
        for name, mode in (("og_fast", "fast_pass"),
                           ("og_slow", "slow_tier2")):
            if name not in bench:
                cmd = [str(LOADER), "og-bench", str(TIER1_OBJ),
                       str(TIER2_OBJ), "--tier1-model",
                       str(promoted["tier1_csv"]), "--tier2-model",
                       str(promoted["tier2_csv"]), "--mode", mode,
                       "--repeats", str(BENCH_REPEATS)]
                bench[name] = _empty_bench(cmd, err)
                bench[name]["bench_mode"] = mode
                bench[name]["seed_row_found"] = False
                bench[name]["seed_row_index"] = None
        bench["og_fast"].setdefault("check_tier2_execs_equals_zero", None)
        bench["og_slow"].setdefault("check_tier2_execs_equals_repeats", None)
        seed_selection["error"] = err
    seed_selection["fast"] = fast_meta
    seed_selection["slow"] = slow_meta
    bench["seed_selection"] = seed_selection
    try:
        bench["egress_tc_bench"] = run_egress_bench_attempt(promoted)
    except Exception as exc:
        bench["egress_tc_bench"] = {
            "attempts": [], "tc_bench_supported": False,
            "verifier_processed_insns": None, "verifier_source": None,
            "error": "%s: %s" % (type(exc).__name__, exc)}
    bench_rcs = []
    for name in ("noop", "vanilla", "advtrain", "og_fast", "og_slow"):
        bench_rcs.extend([int(r) for r in _as_dict(
            bench.get(name)).get("rcs", [])])
    for att in _as_dict(bench.get("egress_tc_bench")).get("attempts", []):
        if isinstance(att, dict) and att.get("rc") is not None:
            bench_rcs.append(int(att["rc"]))
    bench["bench_rcs"] = bench_rcs
    bench["bench_rc_note"] = ("bench rc!=0 / launch failure recorded, "
                              "not fatal (eval-class failure policy)")
    return bench


def compute_effective_latency(bench):
    out = {"formula": "L_eff_ns = r*L_fast_ns + (1-r)*L_slow_ns",
           "r_source": ("brief-prescribed regime fractions "
                        "(http2=0.4135, pcap_evaluated=0.2595, "
                        "mixed_normal=0.0192)"),
           "L_fast_ns": _as_dict(bench.get("og_fast")).get(
               "kernel_median_ns"),
           "L_slow_ns": _as_dict(bench.get("og_slow")).get(
               "kernel_median_ns"),
           "baseline_kernel_median_ns": {
               name: _as_dict(bench.get(name)).get("kernel_median_ns")
               for name in ("noop", "vanilla", "advtrain")},
           "regimes": {}}
    fast_ns = _as_float(out["L_fast_ns"])
    slow_ns = _as_float(out["L_slow_ns"])
    for label, r in EFF_REGIMES:
        entry = {"r": float(r), "offload_r": float(r),
                 "L_fast_ns": out["L_fast_ns"],
                 "L_slow_ns": out["L_slow_ns"], "L_eff_ns": None}
        if fast_ns is None or slow_ns is None:
            entry["error"] = ("kernel median missing (og_fast=%s "
                              "og_slow=%s)" % (_fmt(out["L_fast_ns"]),
                                               _fmt(out["L_slow_ns"])))
        else:
            entry["L_eff_ns"] = float(r) * fast_ns + (1.0 - float(r)) * slow_ns
        out["regimes"][label] = entry
    return out


def run_verifier_section(cal7d1, noop_blk, og_fast_blk):
    sec = {}
    try:
        os.makedirs(PIN_DIR, exist_ok=True)
    except OSError:
        pass
    # OG attach (tier1/tier2/egress_tc), then detach.
    pre = detach_host("verifier-og-pre-detach")
    argv = _og_attach_argv(cal7d1)
    cap = run_capture(argv, timeout=120, log_tag="verifier-og-attach")
    rec = _parse_attach(cap)
    rec["pre_detach"] = pre
    rec["detach"] = detach_host("verifier-og-detach")
    rec["ok"] = bool(cap["rc"] == 0 and rec.get("tc_attached") is True)
    sec["og_attach"] = rec
    og_parsed = _as_dict(rec.get("json"))
    # Vanilla attach, then detach.
    pre2 = detach_host("verifier-vanilla-pre-detach")
    argv2 = _vanilla_attach_argv(cal7d1)
    cap2 = run_capture(argv2, timeout=120,
                       log_tag="verifier-vanilla-attach")
    rec2 = _parse_attach(cap2)
    rec2["pre_detach"] = pre2
    rec2["detach"] = detach_host("verifier-vanilla-detach")
    rec2["ok"] = bool(cap2["rc"] == 0 and rec2.get("tc_attached") is True)
    sec["vanilla_attach"] = rec2
    van_parsed = _as_dict(rec2.get("json"))
    counts = {}
    counts["tier1"] = _prog_entry(og_parsed, "tier1",
                                  "og-attach-host (this run)")
    counts["tier2"] = _prog_entry(og_parsed, "tier2",
                                  "og-attach-host (this run)")
    counts["egress_tc"] = _prog_entry(og_parsed, "egress_tc",
                                      "og-attach-host (this run)")
    counts["vanilla"] = _prog_entry(van_parsed, "vanilla",
                                    "og-attach-vanilla-host (this run)")
    noop_ver = None
    noop_nr = None
    for v in _as_dict(noop_blk).get("verifier_processed_insns_trials", []):
        if isinstance(v, int):
            noop_ver = int(v)
            break
    for v in _as_dict(noop_blk).get("nr_prog_insns_trials", []):
        if isinstance(v, int):
            noop_nr = int(v)
            break
    counts["noop"] = {"verifier_processed_insns": noop_ver,
                      "nr_prog_insns": noop_nr,
                      "jited_prog_len": None, "xlated_prog_len": None,
                      "source": "legacy bench noop trials (this run)"}
    fallback = _find_egress_verifier_in_receipts()
    sec["egress_attach_receipt_fallback"] = fallback
    if counts["egress_tc"]["verifier_processed_insns"] is None \
            and fallback.get("value") is not None:
        counts["egress_tc"]["attach_verifier_processed_insns"] = None
        counts["egress_tc"]["verifier_processed_insns"] = fallback["value"]
        counts["egress_tc"]["source"] = (
            "attach receipt fallback: %s" % fallback.get("source"))
    sec["counts"] = counts
    sec["all_five_present"] = bool(all(
        counts[k].get("verifier_processed_insns") is not None
        for k in ("tier1", "tier2", "egress_tc", "vanilla", "noop")))
    cross = {}
    trials = _as_dict(og_fast_blk).get("trials", [])
    if trials and isinstance(trials[0], dict):
        for key in ("tier1", "tier2"):
            prog = _as_dict(trials[0].get(key))
            cross[key] = {"verifier_processed_insns": prog.get(
                              "verifier_processed_insns"),
                          "nr_prog_insns": prog.get("nr_prog_insns")}
    sec["og_bench_crosscheck_first_trial"] = cross
    return sec


# ------------------------------------------------------------------ memory audit (Section B)

def scrape_defines(paths):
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
    sizes = {}
    pat = re.compile(
        r"_Static_assert\(\s*sizeof\(\s*struct\s+([A-Za-z_]\w*)\)\s*==\s*(\d+)")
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
            a, b = ev(node.left), ev(node.right)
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
_MAP_KEY_RE = re.compile(r"__type\(\s*key\s*,\s*([^)]+)\)")
_MAP_VALUE_RE = re.compile(r"__type\(\s*value\s*,\s*([^)]+)\)")


def _type_bytes(raw, struct_sizes):
    if raw is None:
        return (None, None)
    raw = str(raw).strip()
    tname = raw[len("struct "):].strip() if raw.startswith("struct ") else raw
    return (tname, struct_sizes.get(tname))


def parse_maps_from_file(path, consts, struct_sizes, ncpu):
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    out = []
    for m in _MAP_RE.finditer(text):
        body, name = m.group("body"), m.group("name")
        tm = _MAP_TYPE_RE.search(body)
        em = _MAP_ENTRIES_RE.search(body)
        km = _MAP_KEY_RE.search(body)
        vm = _MAP_VALUE_RE.search(body)
        mtype = tm.group(1) if tm else None
        expr = em.group(1).strip() if em else None
        key_type, key_bytes = _type_bytes(
            km.group(1) if km else None, struct_sizes)
        val_type, val_bytes = _type_bytes(
            vm.group(1) if vm else None, struct_sizes)
        entries, expr_error = None, None
        if expr is not None:
            try:
                entries = _eval_entries_expr(expr, consts)
            except Exception as exc:
                expr_error = "%s: %s" % (type(exc).__name__, exc)
        percpu = bool(mtype and "PERCPU" in mtype)
        is_ringbuf = bool(mtype and mtype == "BPF_MAP_TYPE_RINGBUF")
        total, note = None, None
        entry_bytes = None
        if entries is not None:
            if is_ringbuf:
                total = int(entries)
                note = ("ringbuf capacity bytes: max_entries is the "
                        "byte size, not an entry count")
            elif key_bytes is not None and val_bytes is not None:
                entry_bytes = int(key_bytes) + int(val_bytes)
                total = int(entries) * int(entry_bytes)
                if percpu:
                    total = total * int(ncpu)
                    note = "PERCPU: entries*(key+value)*%d cpus" % int(ncpu)
            else:
                note = "key/value size unknown (key=%r value=%r)" % (
                    key_type, val_type)
        rec = {"name": name, "file": str(path), "type": mtype,
               "max_entries_expr": expr, "entries": entries,
               "key_type": key_type, "key_bytes": key_bytes,
               "value_type": val_type, "value_bytes": val_bytes,
               "entry_bytes_key_plus_value": entry_bytes,
               "percpu": percpu, "is_ringbuf": is_ringbuf,
               "total_bytes": total,
               "total_kb": (total / 1024.0 if total is not None else None),
               "total_mb": (total / 1048576.0 if total is not None else None),
               "note": note}
        if expr_error:
            rec["entries_error"] = expr_error
        out.append(rec)
    return out


def _maps_total(maps):
    vals = [m["total_bytes"] for m in maps if m.get("total_bytes") is not None]
    return int(sum(vals))


def _map_by_name(maps, name):
    for m in maps:
        if m.get("name") == name:
            return m
    return {}


def audit_memory(ncpu):
    consts = scrape_defines([OG_COMMON_H, COMMON_DEFS_H, TIER1_C, TIER2_C,
                             EGRESS_C, VANILLA_C])
    struct_sizes = scrape_struct_sizes(
        [OG_COMMON_H, COMMON_DEFS_H, VANILLA_C])
    brief_expected = {"og_flow_key": 40, "og_flow_state": 328,
                      "og_egress_reply": 40, "og_syn_cache_entry": 16,
                      "og_subnet_key": 20, "og_subnet_rl": 16,
                      "og_rt_config": 136, "og_metrics": 296,
                      "og_dt_node": 24, "dt_node": 16}
    verification = {}
    for name, expected in sorted(brief_expected.items()):
        parsed = struct_sizes.get(name)
        verification[name] = {"parsed_bytes": parsed,
                              "brief_expected_bytes": int(expected),
                              "matches": bool(parsed == int(expected))}
    errors = []
    by_file = {}
    for label, path in (("tier1", TIER1_C), ("tier2", TIER2_C),
                        ("egress", EGRESS_C), ("vanilla", VANILLA_C)):
        try:
            by_file[label] = parse_maps_from_file(path, consts,
                                                  struct_sizes, ncpu)
        except Exception as exc:
            by_file[label] = []
            errors.append("%s: %s: %s" % (label, type(exc).__name__, exc))
    og_seen, og_skipped = {}, []
    for label in ("tier1", "tier2", "egress"):
        for rec in by_file.get(label, []):
            if rec["name"] in og_seen:
                og_skipped.append({
                    "name": rec["name"], "file": rec["file"],
                    "max_entries_expr": rec.get("max_entries_expr"),
                    "reason": ("duplicate definition of shared map "
                               "already counted from %s"
                               % og_seen[rec["name"]]["file"])})
            else:
                og_seen[rec["name"]] = rec
    og_maps = list(og_seen.values())
    vanilla_maps = by_file.get("vanilla", [])

    def prog_block(maps, components):
        total = _maps_total(maps)
        unpriced = [m["name"] for m in maps
                    if m.get("total_bytes") is None]
        look = {}
        for cname in components:
            rec = _map_by_name(maps, cname)
            look[cname] = {"total_bytes": rec.get("total_bytes"),
                           "entries": rec.get("entries"),
                           "key_bytes": rec.get("key_bytes"),
                           "value_bytes": rec.get("value_bytes"),
                           "present": bool(rec)}
        return {"maps": maps, "map_names": [m["name"] for m in maps],
                "total_bytes": int(total),
                "total_kb": total / 1024.0,
                "total_mb": total / 1048576.0,
                "totals_complete": bool(not unpriced),
                "unpriced_maps": unpriced, "components": look}

    og_total = _maps_total(og_maps)
    van_total = _maps_total(vanilla_maps)
    t1n = _map_by_name(og_maps, "tier1_nodes")
    t2n = _map_by_name(og_maps, "tier2_nodes")
    tier2_bank_check = None
    if all(k in consts for k in ("OG_NUM_EXPERTS",
                                 "OG_TIER2_MAX_NODES_PER_EXPERT")):
        tier2_bank_check = int(2 * consts["OG_NUM_EXPERTS"]
                               * consts["OG_TIER2_MAX_NODES_PER_EXPERT"])
    programs = {
        "vanilla": prog_block(vanilla_maps,
                              ["flow_table", "egress_reply_map",
                               "vanilla_nodes", "og_metrics_map",
                               "og_config_map"]),
        "og_union_deduped": prog_block(
            og_maps,
            ["flow_table", "suspect_flow_map", "lan_reply_map",
             "egress_reply_map", "syn_cache_map", "subnet_rl_map",
             "admission_cms", "tier1_nodes", "tier2_nodes",
             "tier2_scratchpad", "prog_array", "og_config_map",
             "og_metrics_map", "ringbuf_rl_map", "suspect_ringbuf"]),
        "tier1_file": prog_block(by_file.get("tier1", []), []),
        "tier2_file": prog_block(by_file.get("tier2", []), []),
        "egress_file": prog_block(by_file.get("egress", []), []),
    }
    return {
        "method": ("per map: entries scraped from max_entries "
                   "expressions over #defines in the .bpf.c/header "
                   "sources on disk; bytes = entries*(key_bytes+"
                   "value_bytes) with sizes scraped from "
                   "_Static_assert sizeof checks in og_common.h / "
                   "common_defs.h; PERCPU maps additionally x "
                   "os.cpu_count(); RINGBUF total is its byte "
                   "capacity. Kernel LRU hash bucket/bookkeeping "
                   "overhead is EXCLUDED (documented). OG union "
                   "dedupes shared pinned maps by name (tier1 "
                   "definitions first); per-file totals are also "
                   "recorded."),
        "percpu_cpus_used": int(ncpu),
        "percpu_cpus_source": "os.cpu_count() at runtime",
        "struct_sizes_scraped": {k: struct_sizes[k]
                                 for k in sorted(struct_sizes)},
        "struct_verification_vs_brief": verification,
        "defines_scraped": {k: consts[k] for k in sorted(consts) if k in (
            "OG_FLOW_TABLE_MAX", "OG_SUSPECT_MAX", "OG_EGRESS_REPLY_MAX",
            "OG_SYN_CACHE_MAX", "OG_SUBNET_RL_MAX", "OG_LAN_REPLY_MAX",
            "OG_CMS_ROWS", "OG_CMS_BUCKETS", "OG_TIER1_MAX_NODES",
            "OG_TIER2_MAX_NODES_PER_EXPERT", "OG_NUM_EXPERTS",
            "OG_MAX_TREE_NODES", "OG_VANILLA_MAX_NODES")},
        "tier_node_notes": {
            "tier1_nodes_max_entries_expr": t1n.get("max_entries_expr"),
            "tier1_nodes_entries": t1n.get("entries"),
            "tier2_nodes_max_entries_expr": t2n.get("max_entries_expr"),
            "tier2_nodes_entries": t2n.get("entries"),
            "tier2_dual_bank_check_2xexperts_xper_expert":
                tier2_bank_check,
            "og_dt_node_bytes": struct_sizes.get("og_dt_node"),
            "dt_node_bytes_common_defs": struct_sizes.get("dt_node"),
            "vanilla_nodes_max_entries_expr": _map_by_name(
                vanilla_maps, "vanilla_nodes").get("max_entries_expr")},
        "og_maps": og_maps,
        "og_duplicates_skipped": og_skipped,
        "vanilla_maps": vanilla_maps,
        "maps_by_file": {k: v for k, v in by_file.items()},
        "programs": programs,
        "og_total_bytes": int(og_total),
        "og_total_kb": og_total / 1024.0,
        "og_total_mb": og_total / 1048576.0,
        "og_unpriced_maps": [m["name"] for m in og_maps
                             if m.get("total_bytes") is None],
        "vanilla_total_bytes": int(van_total),
        "vanilla_total_kb": van_total / 1024.0,
        "vanilla_total_mb": van_total / 1048576.0,
        "vanilla_unpriced_maps": [m["name"] for m in vanilla_maps
                                  if m.get("total_bytes") is None],
        "lru_hash_overhead_note": ("excluded: totals are "
                                   "entries*(key+value) payload only; "
                                   "kernel LRU hash bookkeeping is "
                                   "not counted"),
        "errors": errors}


# ------------------------------------------------------------------ CPU isolation (Section C)

def _gen_rows(rng, n_benign, n_attack, port0):
    X, y, fams, experts, keys = [], [], [], [], []
    attack_fams = ["slowloris", "http_flood", "tls_c2"]
    rows = [(0, "benign_normal" if (i % 10) < 7 else "benign_flash")
            for i in range(int(n_benign))]
    rows += [(1, attack_fams[i % len(attack_fams)])
             for i in range(int(n_attack))]
    rng.shuffle(rows)
    for i, (label, fam) in enumerate(rows):
        pkts = int(rng.randint(4, 400))
        avg = int(rng.randint(60, 1200))
        mn = int(max(40, avg - rng.randint(0, max(1, avg // 2))))
        mx = int(avg + rng.randint(0, 500))
        small = int(rng.randint(0, pkts + 1))
        dur = int(rng.randint(1000, 5000000))
        iat_avg = max(1, dur // max(1, pkts - 1))
        mn_iat = int(max(0, iat_avg // 2))
        mx_iat = int(iat_avg * 2 + rng.randint(0, 1000))
        srv_pkts = int(rng.randint(0, pkts + 1))
        srv_bytes = int(srv_pkts * avg + rng.randint(0, 1000))
        feats = [int(pkts * avg), avg, mn, mx, int(mx - mn), small,
                 pkts, dur, int(iat_avg), mn_iat, mx_iat,
                 int(mx_iat - mn_iat), int(rng.randint(0, 5000)),
                 int(rng.randint(0, pkts + 1)),
                 int(rng.randint(0, pkts + 1)),
                 srv_pkts, srv_bytes, int(rng.randint(0, 1000))]
        X.append(feats)
        y.append(int(label))
        fams.append(str(fam))
        experts.append(int(rng.randint(0, 3)))
        keys.append(("10.10.1.2" if i % 2 == 0 else "10.10.1.3",
                     int(port0 + i), "10.10.2.2",
                     8080 if i % 3 else 8443, 6))
    return (np.asarray(X, dtype=np.int64), np.asarray(y, dtype=np.int64),
            fams, np.asarray(experts, dtype=np.int64), keys)


def gen_cp_files():
    CP_DIR.mkdir(parents=True, exist_ok=True)
    rng = np.random.RandomState(CP_SEED)
    specs = {"pool": (80, 80, 41000, CP_DIR / "cp_pool.csv"),
             "replay": (120, 120, 42000, CP_DIR / "cp_replay.csv"),
             "golden": (100, 20, 43000, CP_DIR / "cp_golden.csv")}
    out = {"seed": CP_SEED, "row_fields": list(cl.ROW_FIELDS),
           "dir": str(CP_DIR), "files": {}}
    for name, (nb, na, port0, path) in specs.items():
        X, y, fams, experts, keys = _gen_rows(rng, nb, na, port0)
        cl.write_rows_csv(str(path), X, y, fams, experts, keys)
        out["files"][name] = {
            "path": str(path), "rows": int(len(y)),
            "benign_rows": int(np.sum(y == 0)),
            "attack_rows": int(np.sum(y == 1)),
            "sha256": _sha256_file(path)}
    return out


def _rusage_maxrss_kb():
    if resource is None:
        return None
    try:
        return int(resource.getrusage(
            resource.RUSAGE_CHILDREN).ru_maxrss)
    except Exception:
        return None


def cp_once(cond, taskset_list, out_dir, cp_files, t_window0):
    files = cp_files["files"]
    base = (list(taskset_list) + [PY, str(REPO / "control_plane"
                                          / "continual_learner.py"),
                                  "retrain",
                                  "--pool-csv", files["pool"]["path"],
                                  "--golden-csv", files["golden"]["path"],
                                  "--replay-csv", files["replay"]["path"],
                                  "--mode", "guarded",
                                  "--out-dir", str(out_dir),
                                  "--init-tier1", str(OG_BIDIR_T1),
                                  "--init-tier2", str(OG_BIDIR_T2),
                                  "--init-calibration", str(OG_BIDIR_CAL),
                                  "--seed", str(CP_SEED)])
    time_path = shutil.which("/usr/bin/time") or shutil.which("time")
    cmd = ([time_path, "-v"] + base) if time_path else list(base)
    rss_before = _rusage_maxrss_kb()
    rec = {"cond": cond, "taskset": list(taskset_list),
           "cmd": [str(c) for c in cmd], "time_v_path": time_path,
           "rc": None, "timeout": False, "wall_ms": None,
           "start_offset_s": None, "end_offset_s": None,
           "retrain_ms": None, "canary_ms": None, "total_ms": None,
           "child_cpu_affinity": None, "promoted": None,
           "decision": None, "peak_rss_mb": None,
           "peak_rss_method": None, "report_keys_present": []}
    t0 = time.monotonic()
    rec["start_offset_s"] = float(t0 - t_window0)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            cwd=str(REPO))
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
    t_end = time.monotonic()
    rec["end_offset_s"] = float(t_end - t_window0)
    rec["wall_ms"] = float(t_end - t0) * 1000.0
    rec["rc"] = proc.returncode
    rec["timeout"] = bool(timed_out)
    _log_append("cp-%s" % cond,
                "$ %s\nrc=%s timeout=%s\n[stdout]\n%s\n[stderr]\n%s\n---"
                % (" ".join(cmd), rec["rc"], timed_out, out, err))
    log_path = str(_log_path("cp-%s" % cond))
    rec["log"] = log_path
    try:
        report = parse_json_lastline(out)
    except ValueError as exc:
        report = {"_parse_error": str(exc)}
    rec["report_keys_present"] = sorted([k for k in report.keys()
                                         if not k.startswith("_")])
    rec["retrain_ms"] = _as_float(report.get("retrain_ms"))
    rec["canary_ms"] = _as_float(report.get("canary_ms"))
    rec["total_ms"] = _as_float(report.get("total_ms"))
    aff = report.get("child_cpu_affinity")
    rec["child_cpu_affinity"] = ([int(v) for v in aff]
                                 if isinstance(aff, list) else None)
    rec["promoted"] = report.get("promoted")
    rec["decision"] = report.get("decision")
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
                "resource.getrusage(RUSAGE_CHILDREN) ru_maxrss delta "
                "kb->mb (cumulative-max semantics, approx)")
    return rec


def cp_loop(cond, taskset_list, out_dir, cp_files, stop_event, holder,
            t_window0):
    iterations = []
    try:
        while not stop_event.is_set() and len(iterations) < CP_MAX_ITERS:
            try:
                iterations.append(cp_once(cond, taskset_list, out_dir,
                                          cp_files, t_window0))
            except Exception as exc:
                holder["error"] = "%s: %s" % (type(exc).__name__, exc)
                break
    finally:
        holder["iterations"] = iterations
        holder["iterations_capped"] = (
            len(iterations) >= CP_MAX_ITERS and not stop_event.is_set())


def _multi_argv(duration, seed, out_json):
    return [PY, str(REPO / "attack_engine" / "live_multi_benign.py"),
            "--duration", str(float(duration)), "--target", VIC_IP,
            "--source-ips", "%s,%s" % (ATT_IP, ATT_IP2),
            "--seed", str(int(seed)), "--concurrency", "8",
            "--profile", "mixed", "--output", str(out_json)]


def run_cpu_condition(cond, pinned, cp_files, cp_error):
    rec = {"condition": cond, "pinned": pinned,
           "duration_s_nominal": float(CONDITION_S),
           "taskset": (list(PINNED_TASKSET) if pinned is True else
                       list(UNPINNED_TASKSET) if pinned is False else []),
           "clear_state": None, "stats_before_rc": None,
           "stats_after_rc": None, "stats_deltas": {},
           "drops_delta": None, "tier2_drop_delta": None,
           "generator": {}, "requests_per_sec": None,
           "attempted_per_sec": None, "completion_rate": None,
           "completion_pct": None, "median_ms": None, "p95_ms": None,
           "cp_iterations": 0, "cp_iterations_launched": 0,
           "cp_iterations_completed_total": 0, "cp_wall_ms": 0.0,
           "cp_wall_ms_all_completed": 0.0, "peak_rss_mb": None,
           "child_cpu_affinity": None,
           "child_cpu_affinity_notes": None,
           "cp_iterations_detail": [], "cp_error": cp_error,
           "window_actual_s": None, "error": None}
    try:
        cap = run_capture([str(LOADER), "og-clear-state", PIN_DIR],
                          timeout=30, log_tag="cp-clear-%s" % cond)
        rec["clear_state"] = {"argv": cap["argv"], "rc": cap["rc"],
                              "timeout": cap["timeout"],
                              "stderr_tail": _tail(cap["stderr"], 600)}
    except Exception as exc:
        rec["clear_state"] = {"error": "%s: %s"
                              % (type(exc).__name__, exc)}
    before, brec = get_stats()
    rec["stats_before_rc"] = brec.get("rc")
    cp_enabled = pinned is not None and cp_files is not None
    stop_event = threading.Event()
    holder = {"iterations": [], "error": None,
              "iterations_capped": False}
    thread = None
    t0 = time.monotonic()
    window_end = t0 + float(CONDITION_S)
    gen_h = None
    gen_wait = {"rc": None, "timeout": True}
    out_json = LOG_DIR / ("phase7e_gen_%s.json" % cond)
    try:
        if cp_enabled:
            out_dir = CP_DIR / ("cp_out_%s" % cond)
            thread = threading.Thread(
                target=cp_loop,
                args=(cond, rec["taskset"], out_dir, cp_files, stop_event,
                      holder, t0), daemon=True)
            thread.start()
        argv = _multi_argv(CONDITION_S, CP_SEED, out_json)
        gen_h = start_bg(argv, ns=ATT, tag="gen-%s" % cond)
        gen_wait = wait_bg(gen_h, timeout=float(CONDITION_S) + 60.0)
    except Exception as exc:
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        stop_event.set()
        if thread is not None:
            thread.join(timeout=float(CP_ITER_TIMEOUT_S) + 30.0)
    rec["window_actual_s"] = float(time.monotonic() - t0)
    rec["generator_wait"] = gen_wait
    if gen_h is not None:
        rec["generator_argv"] = gen_h.get("cmd")
        rec["generator_log_out"] = gen_h.get("log_out")
        rec["generator_log_err"] = gen_h.get("log_err")
    gen = {}
    if out_json.exists():
        gen, _gerr = load_json_file(out_json)
    if not gen and gen_h is not None:
        txt = ""
        try:
            txt = Path(gen_h.get("log_out", "")).read_text(
                encoding="utf-8", errors="replace")
        except (OSError, TypeError):
            txt = ""
        gen = _parse_json_maybe(txt)
    gen = _as_dict(gen)
    rec["generator"] = {k: gen.get(k) for k in (
        "flows_attempted", "flows_completed", "completion_rate",
        "http_errors", "median_ms", "p95_ms", "latency_sample_count",
        "bytes_downloaded", "duration_s", "profile")}
    comp = gen.get("flows_completed")
    att = gen.get("flows_attempted")
    dur = _as_float(gen.get("duration_s"), float(CONDITION_S)) \
        or float(CONDITION_S)
    rec["completion_rate"] = _as_float(gen.get("completion_rate"))
    rec["completion_pct"] = (rec["completion_rate"] * 100.0
                             if rec["completion_rate"] is not None else None)
    rec["median_ms"] = _as_float(gen.get("median_ms"))
    rec["p95_ms"] = _as_float(gen.get("p95_ms"))
    rec["requests_per_sec"] = (_as_float(comp) / dur
                               if comp is not None else None)
    rec["attempted_per_sec"] = (_as_float(att) / dur
                                if att is not None else None)
    after, arec = get_stats()
    rec["stats_after_rc"] = arec.get("rc")
    deltas = {}
    for k in STATS_DELTA_KEYS:
        deltas[k] = int(_as_int(after.get(k)) - _as_int(before.get(k)))
    rec["stats_deltas"] = deltas
    rec["tier2_drop_delta"] = int(deltas.get("tier2_drop", 0))
    rec["drops_delta"] = int(deltas.get("tier2_drop", 0)
                             + deltas.get("tier1_fast_drop", 0))
    rec["drops_delta_note"] = ("tier2_drop + tier1_fast_drop "
                               "og-stats deltas (this condition window)")
    its = list(holder.get("iterations") or [])
    rec["cp_error_detail"] = holder.get("error")
    rec["cp_iterations_capped"] = bool(holder.get("iterations_capped"))
    rec["cp_iterations_launched"] = int(len(its))
    def _completed(it):
        return bool(it.get("rc") == 0
                    and it.get("retrain_ms") is not None
                    and it.get("end_offset_s") is not None)
    completed = [it for it in its if _completed(it)]
    in_window = [it for it in completed
                 if float(it["end_offset_s"]) <= float(CONDITION_S)]
    rec["cp_iterations_completed_total"] = int(len(completed))
    rec["cp_iterations"] = int(len(in_window)) if cp_enabled else 0
    rec["cp_wall_ms"] = float(sum(
        (_as_float(it.get("retrain_ms"), 0.0) or 0.0)
        + (_as_float(it.get("canary_ms"), 0.0) or 0.0)
        for it in in_window)) if cp_enabled else 0.0
    rec["cp_wall_ms_all_completed"] = float(sum(
        (_as_float(it.get("retrain_ms"), 0.0) or 0.0)
        + (_as_float(it.get("canary_ms"), 0.0) or 0.0)
        for it in completed)) if cp_enabled else 0.0
    rss_vals = [float(it["peak_rss_mb"]) for it in in_window
                if it.get("peak_rss_mb") is not None]
    if not rss_vals:
        rss_vals = [float(it["peak_rss_mb"]) for it in completed
                    if it.get("peak_rss_mb") is not None]
    rec["peak_rss_mb"] = float(max(rss_vals)) if rss_vals else None
    affs = []
    for it in (in_window or completed):
        aff = it.get("child_cpu_affinity")
        if isinstance(aff, list):
            affs.append([int(v) for v in aff])
    rec["child_cpu_affinity"] = affs[0] if affs else None
    rec["child_cpu_affinity_all_iterations"] = affs
    if pinned is None:
        rec["child_cpu_affinity_notes"] = "idle: no CP process launched"
    elif not affs:
        rec["child_cpu_affinity_notes"] = (
            "no completed CP iteration reported an affinity")
    slim = []
    for it in its:
        slim.append({k: it.get(k) for k in (
            "rc", "timeout", "wall_ms", "start_offset_s",
            "end_offset_s", "retrain_ms", "canary_ms", "total_ms",
            "child_cpu_affinity", "promoted", "decision",
            "peak_rss_mb", "log")})
    rec["cp_iterations_detail"] = slim
    return rec


# ------------------------------------------------------------------ criteria / summary

REQUIRED_CRITERIA = [
    "bench_paths_recorded", "bench_kernel_medians_present",
    "og_fast_seed_row_found_recorded", "og_fast_tier2_execs_recorded",
    "og_slow_tier2_execs_recorded", "effective_latency_regimes_recorded",
    "verifier_all5_present", "memory_totals_recorded",
    "cpu_conditions_recorded", "cpu_idle_no_cp",
    "cpu_pinned_iterations_positive", "cpu_unpinned_iterations_positive",
    "cpu_pinned_affinity_recorded", "cpu_unpinned_affinity_recorded",
    "cpu_pinned_affinity_ok", "cpu_unpinned_affinity_ok",
    "egress_tc_bench_attempt_recorded", "cleanup_pins_gone",
]


def compute_criteria(receipt):
    bench = _as_dict(receipt.get("bench"))
    eff = _as_dict(receipt.get("effective_latency"))
    ver = _as_dict(receipt.get("verifier"))
    mem = _as_dict(receipt.get("memory"))
    cpu = _as_dict(receipt.get("cpu_isolation"))
    cleanup = _as_dict(receipt.get("cleanup"))
    conds = _as_dict(cpu.get("conditions"))

    def _cond(name):
        return _as_dict(conds.get(name))

    return {
        "bench_paths_recorded": bool(all(
            isinstance(bench.get(n), dict) and bench.get(n) for n in
            ("noop", "vanilla", "advtrain", "og_fast", "og_slow"))),
        "bench_kernel_medians_present": bool(all(
            _as_dict(bench.get(n)).get("kernel_median_ns") is not None
            for n in ("noop", "vanilla", "advtrain", "og_fast",
                      "og_slow"))),
        "og_fast_seed_row_found_recorded": bool(
            "seed_row_found" in _as_dict(bench.get("og_fast"))),
        "og_fast_tier2_execs_recorded": bool(
            _as_dict(bench.get("og_fast")).get("tier2_execs_median")
            is not None),
        "og_slow_tier2_execs_recorded": bool(
            _as_dict(bench.get("og_slow")).get("tier2_execs_median")
            is not None),
        "effective_latency_regimes_recorded": bool(all(
            label in _as_dict(eff.get("regimes")) for label, _r
            in EFF_REGIMES)),
        "verifier_all5_present": bool(ver.get("all_five_present")),
        "memory_totals_recorded": bool(
            mem.get("og_total_bytes") is not None
            and mem.get("vanilla_total_bytes") is not None
            and _as_dict(mem.get("struct_sizes_scraped"))),
        "cpu_conditions_recorded": bool(all(
            isinstance(conds.get(n), dict) and conds.get(n) for n in
            ("idle", "pinned", "unpinned"))),
        "cpu_idle_no_cp": bool(_cond("idle").get("cp_iterations") == 0),
        "cpu_pinned_iterations_positive": bool(
            _as_int(_cond("pinned").get("cp_iterations"), 0) >= 1),
        "cpu_unpinned_iterations_positive": bool(
            _as_int(_cond("unpinned").get("cp_iterations"), 0) >= 1),
        "cpu_pinned_affinity_recorded": bool(
            _cond("pinned").get("child_cpu_affinity") is not None),
        "cpu_unpinned_affinity_recorded": bool(
            _cond("unpinned").get("child_cpu_affinity") is not None),
        "cpu_pinned_affinity_ok": bool(
            _cond("pinned").get("child_cpu_affinity") == [12, 13, 14, 15]),
        "cpu_unpinned_affinity_ok": bool(
            _cond("unpinned").get("child_cpu_affinity")
            == list(range(16))),
        "egress_tc_bench_attempt_recorded": bool(
            _as_dict(bench.get("egress_tc_bench")).get("attempts")),
        "cleanup_pins_gone": bool(
            _as_dict(cleanup.get("pins")).get("pins_gone")),
    }


def render_summary(r):
    L = []
    phase = _as_dict(r.get("phase"))
    env = _as_dict(r.get("environment"))
    L.append("OrthoGuard-XDP Phase 7E RQ4 summary")
    L.append("phase = phase7e-rq4")
    L.append("status = %s" % _fmt(phase.get("status")))
    L.append("exit_code = %s" % _fmt(_as_dict(r.get("summary")).get(
        "exit_code")))
    L.append("")
    L.append("== Environment ==")
    L.append("  uname = %s" % env.get("uname", ""))
    L.append("  cpu_count = %s affinity = %s python = %s"
             % (_fmt(env.get("nproc")), _fmt(env.get("sched_affinity")),
                PY))
    L.append("  loader_exists = %s" % _fmt(env.get("loader_exists")))
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("")
    L.append("== A. Kernel bench (trials=%d repeats=%d) =="
             % (BENCH_TRIALS, BENCH_REPEATS))
    bench = _as_dict(r.get("bench"))
    L.append("  promoted_models = %s"
             % _fmt(_as_dict(bench.get("promoted_models")).get("source")))
    for name in ("noop", "vanilla", "advtrain", "og_fast", "og_slow"):
        blk = _as_dict(bench.get(name))
        extra = ""
        if "seed_row_found" in blk:
            extra += " seed_row_found=%s" % _fmt(blk.get("seed_row_found"))
        if blk.get("tier2_execs_median") is not None:
            extra += " tier2_execs_median=%s" % _fmt(
                blk.get("tier2_execs_median"))
        L.append("  %s kernel_median_ns=%s kernel_iqr_ns=%s "
                 "wall_median_ns=%s rcs=%s%s"
                 % (name, _fmt(blk.get("kernel_median_ns")),
                    _fmt(blk.get("kernel_iqr_ns")),
                    _fmt(blk.get("wall_median_ns")),
                    _fmt(blk.get("rcs")), extra))
    eg = _as_dict(bench.get("egress_tc_bench"))
    L.append("  egress_tc_bench supported=%s verifier=%s attempts=%d"
             % (_fmt(eg.get("tc_bench_supported")),
                _fmt(eg.get("verifier_processed_insns")),
                len(eg.get("attempts") or [])))
    eff = _as_dict(r.get("effective_latency"))
    L.append("  L_fast_ns=%s L_slow_ns=%s"
             % (_fmt(eff.get("L_fast_ns")), _fmt(eff.get("L_slow_ns"))))
    for label, _r in EFF_REGIMES:
        ent = _as_dict(_as_dict(eff.get("regimes")).get(label))
        L.append("  L_eff[%s] r=%s L_eff_ns=%s"
                 % (label, _fmt(ent.get("r")), _fmt(ent.get("L_eff_ns"))))
    ver = _as_dict(r.get("verifier"))
    counts = _as_dict(ver.get("counts"))
    L.append("== Verifier (all_five_present=%s) =="
             % _fmt(ver.get("all_five_present")))
    for key in ("tier1", "tier2", "egress_tc", "vanilla", "noop"):
        ent = _as_dict(counts.get(key))
        L.append("  %s verifier_processed_insns=%s nr_prog_insns=%s "
                 "source=%s" % (key,
                                _fmt(ent.get("verifier_processed_insns")),
                                _fmt(ent.get("nr_prog_insns")),
                                _fmt(ent.get("source"))))
    mem = _as_dict(r.get("memory"))
    L.append("== B. Memory audit ==")
    L.append("  percpu_cpus_used=%s og_total_bytes=%s (%.3f MB) "
             "vanilla_total_bytes=%s (%.3f MB) unpriced_og=%s "
             "unpriced_vanilla=%s"
             % (_fmt(mem.get("percpu_cpus_used")),
                _fmt(mem.get("og_total_bytes")),
                _as_float(mem.get("og_total_mb"), 0.0) or 0.0,
                _fmt(mem.get("vanilla_total_bytes")),
                _as_float(mem.get("vanilla_total_mb"), 0.0) or 0.0,
                _fmt(mem.get("og_unpriced_maps")),
                _fmt(mem.get("vanilla_unpriced_maps"))))
    progs = _as_dict(mem.get("programs"))
    for pname in ("vanilla", "og_union_deduped"):
        blk = _as_dict(progs.get(pname))
        L.append("  program %s total_bytes=%s total_kb=%s maps=%s"
                 % (pname, _fmt(blk.get("total_bytes")),
                    _fmt(blk.get("total_kb")),
                    _fmt(blk.get("map_names"))))
    L.append("  note: %s" % _fmt(mem.get("lru_hash_overhead_note")))
    cpu = _as_dict(r.get("cpu_isolation"))
    conds = _as_dict(cpu.get("conditions"))
    L.append("== C. CPU isolation (12s/condition) ==")
    for name in ("idle", "pinned", "unpinned"):
        c = _as_dict(conds.get(name))
        L.append("  %s req/s=%s completion=%s median_ms=%s p95_ms=%s "
                 "cp_iterations=%s cp_wall_ms=%s peak_rss_mb=%s "
                 "affinity=%s drops_delta=%s tier2_drop_delta=%s"
                 % (name, _fmt(c.get("requests_per_sec")),
                    _fmt(c.get("completion_rate")),
                    _fmt(c.get("median_ms")), _fmt(c.get("p95_ms")),
                    _fmt(c.get("cp_iterations")), _fmt(c.get("cp_wall_ms")),
                    _fmt(c.get("peak_rss_mb")),
                    _fmt(c.get("child_cpu_affinity")),
                    _fmt(c.get("drops_delta")),
                    _fmt(c.get("tier2_drop_delta"))))
    cleanup = _as_dict(r.get("cleanup"))
    L.append("== Cleanup ==")
    L.append("  pins_gone=%s pin_entries=%s"
             % (_fmt(_as_dict(cleanup.get("pins")).get("pins_gone")),
                _fmt(_as_dict(cleanup.get("pins")).get("pin_entries"))))
    L.append("== Criteria ==")
    crit = _as_dict(r.get("criteria"))
    for key in REQUIRED_CRITERIA:
        L.append("  %s = %s" % (key, _fmt(crit.get(key))))
    summ = _as_dict(r.get("summary"))
    L.append("  criteria_method = %s" % _fmt(summ.get("criteria_method")))
    L.append("  receipts = %s ; %s" % (RECEIPT_JSON, RECEIPT_TXT))
    L.append("  logs = /tmp/og_testbed/phase7e_*.log")
    if phase.get("error"):
        L.append("error = %s" % phase.get("error"))
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ main

def main(argv=None):
    ncpu = os.cpu_count() or 1
    try:
        affinity = sorted(int(v) for v in os.sched_getaffinity(0))
    except (AttributeError, OSError, ValueError):
        affinity = []
    receipt = {
        "phase": {"name": "phase7e-rq4", "status": "running",
                  "disclaimer": RULE9_DISCLAIMER},
        "environment": {"uname": "", "nproc": int(ncpu),
                        "sched_affinity": affinity,
                        "python_executable": PY,
                        "log_dir": str(LOG_DIR), "cp_dir": str(CP_DIR),
                        "pin_dir": PIN_DIR, "disclaimer": RULE9_DISCLAIMER},
        "bench": {},
        "effective_latency": {},
        "verifier": {},
        "memory": {},
        "cpu_isolation": {},
        "cleanup": {},
        "criteria": {},
        "summary": {},
    }
    fatal_error = None
    cpu_attach_attempted = False
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        CP_DIR.mkdir(parents=True, exist_ok=True)
        uname_cap = run_capture(["uname", "-a"], timeout=15,
                                log_tag="env-uname")
        receipt["environment"]["uname"] = (uname_cap["stdout"] or "").strip()
        receipt["environment"]["loader_exists"] = bool(LOADER.is_file())
        receipt["environment"]["objects"] = {
            "noop": bool(NOOP_OBJ.is_file()),
            "vanilla": bool(VANILLA_OBJ.is_file()),
            "tier1": bool(TIER1_OBJ.is_file()),
            "tier2": bool(TIER2_OBJ.is_file()),
            "egress_tc": bool(EGRESS_OBJ.is_file())}
        receipt["environment"]["models"] = {
            "vanilla_csv": bool(VANILLA_CSV.is_file()),
            "advtrain_csv": bool(ADVTRAIN_CSV.is_file()),
            "og_bidir_tier1": bool(OG_BIDIR_T1.is_file()),
            "og_bidir_tier2": bool(OG_BIDIR_T2.is_file()),
            "promoted_tier1": bool(PROM_T1.is_file()),
            "promoted_tier2": bool(PROM_T2.is_file())}
        receipt["environment"]["tools"] = {
            "taskset": shutil.which("taskset"),
            "gnu_time": (shutil.which("/usr/bin/time")
                         or shutil.which("time") or None)}
        cal7d1 = load_bidir_calibration(OG_BIDIR_CAL)
        receipt["environment"]["calibration_7d1_bidir"] = {
            k: cal7d1.get(k) for k in ("tier2_vote_threshold",
                                      "sticky_weight", "sticky_weight_x10",
                                      "other_weight", "min_pkts_to_eval")}
        promoted = select_promoted_models()
        prom_cal_path = Path(promoted["calibration_json"])
        prom_cal = (load_bidir_calibration(prom_cal_path)
                    if prom_cal_path.exists()
                    else {"min_pkts_to_eval": 4})
        min_pkts = _as_int(prom_cal.get("min_pkts_to_eval", 4), 4)
        receipt["environment"]["promoted_min_pkts_used"] = int(min_pkts)

        # ---- A. bench + effective latency (recorded per path) ----
        bench = run_bench_suite(promoted, min_pkts)
        receipt["bench"] = bench
        receipt["effective_latency"] = compute_effective_latency(bench)
        print("phase7e-rq4: bench suite recorded", flush=True)

        # ---- A. verifier attaches ----
        receipt["verifier"] = run_verifier_section(
            cal7d1, bench.get("noop"), bench.get("og_fast"))
        counts = _as_dict(_as_dict(receipt["verifier"]).get("counts"))
        eg_ent = _as_dict(counts.get("egress_tc"))
        if isinstance(receipt["bench"].get("egress_tc_bench"), dict):
            receipt["bench"]["egress_tc_bench"][
                "verifier_processed_insns"] = eg_ent.get(
                    "verifier_processed_insns")
            receipt["bench"]["egress_tc_bench"]["verifier_source"] = \
                eg_ent.get("source")
        print("phase7e-rq4: verifier section recorded", flush=True)

        # ---- B. memory audit ----
        try:
            receipt["memory"] = audit_memory(int(ncpu))
        except Exception as exc:
            receipt["memory"] = {
                "error": "%s: %s" % (type(exc).__name__, exc),
                "percpu_cpus_used": int(ncpu), "og_total_bytes": None,
                "vanilla_total_bytes": None, "struct_sizes_scraped": {}}
        print("phase7e-rq4: memory audit recorded", flush=True)

        # ---- C. CPU isolation ----
        cpu_sec = {"condition_duration_s": float(CONDITION_S),
                   "bench_repeats": BENCH_REPEATS,
                   "attach_models": str(OG_BIDIR_T1),
                   "cp_files": {}, "conditions": {}}
        cp_files, cp_error = None, None
        try:
            cp_files = gen_cp_files()
            cpu_sec["cp_files"] = cp_files
            print("phase7e-rq4: CP synthetic CSVs written to %s"
                  % CP_DIR, flush=True)
        except Exception as exc:
            cp_error = "%s: %s" % (type(exc).__name__, exc)
            cpu_sec["cp_files"] = {"error": cp_error}
        try:
            os.makedirs(PIN_DIR, exist_ok=True)
        except OSError:
            pass
        cpu_sec["pre_detach"] = detach_host("cpu-pre-detach")
        cpu_attach_attempted = True
        argv = _og_attach_argv(cal7d1)
        cap = run_capture(argv, timeout=120, log_tag="cpu-og-attach")
        attach_rec = _parse_attach(cap)
        attach_rec["ok"] = bool(cap["rc"] == 0
                                and attach_rec.get("tc_attached") is True)
        cpu_sec["attach"] = attach_rec
        print("phase7e-rq4: cpu attach ok=%s" % attach_rec["ok"],
              flush=True)
        conditions = {}
        for cond, pinned in (("idle", None), ("pinned", True),
                             ("unpinned", False)):
            try:
                conditions[cond] = run_cpu_condition(cond, pinned,
                                                     cp_files, cp_error)
            except Exception as exc:
                conditions[cond] = {
                    "condition": cond, "pinned": pinned,
                    "cp_iterations": 0, "child_cpu_affinity": None,
                    "error": "%s: %s" % (type(exc).__name__, exc),
                    "traceback_tail": _tail(traceback.format_exc(), 1500)}
            print("phase7e-rq4: condition %s recorded" % cond, flush=True)
        cpu_sec["conditions"] = conditions
        receipt["cpu_isolation"] = cpu_sec
    except Exception as exc:
        fatal_error = exc
        receipt["phase"]["error"] = "%s: %s" % (type(exc).__name__, exc)
        receipt["phase"]["traceback_tail"] = _tail(traceback.format_exc(),
                                                   3000)
        print("phase7e-rq4: FATAL %s: %s" % (type(exc).__name__, exc),
              file=sys.stderr, flush=True)

    # ---- cleanup (finally-equivalent): detach host + pins-gone ----
    cleanup = {}
    try:
        cleanup_all_bg()
    except Exception as exc:
        cleanup["cleanup_all_bg_error"] = "%s: %s" % (
            type(exc).__name__, exc)
    if cpu_attach_attempted or fatal_error is not None:
        try:
            cleanup["detach_final"] = detach_host("final-detach")
        except Exception as exc:
            cleanup["detach_final_error"] = "%s: %s" % (
                type(exc).__name__, exc)
    try:
        cleanup["pins"] = verify_pins_gone()
    except Exception as exc:
        cleanup["pins"] = {"pins_gone": False,
                           "error": "%s: %s" % (type(exc).__name__, exc)}
    receipt["cleanup"] = cleanup

    criteria = compute_criteria(receipt)
    receipt["criteria"] = criteria
    section_names = ("bench", "effective_latency", "verifier", "memory",
                     "cpu_isolation", "cleanup")
    sections_recorded = {name: bool(
        isinstance(receipt.get(name), dict) and receipt.get(name))
        for name in section_names}
    criteria_present = all(k in criteria for k in REQUIRED_CRITERIA)
    pins_gone = bool(_as_dict(cleanup.get("pins")).get("pins_gone"))
    exit_code = 0 if (all(sections_recorded.values()) and criteria_present
                      and pins_gone and fatal_error is None) else 1
    all_criteria_true = bool(criteria_present and all(
        criteria.get(k) is True for k in REQUIRED_CRITERIA))
    if fatal_error is not None:
        status = "error"
    elif exit_code == 0 and all_criteria_true:
        status = "success"
    elif exit_code == 0:
        status = "complete_with_recorded_failures"
    else:
        status = "error"
    # Egress verifier backfill if verifier section ran after bench
    # but before a fatal cpu error path (already done above); keep
    # receipt consistent when verifier recorded and egress blank.
    receipt["phase"]["status"] = status
    receipt["summary"] = {
        "status": status,
        "exit_code": int(exit_code),
        "fatal_error": (None if fatal_error is None else
                        "%s: %s" % (type(fatal_error).__name__,
                                    fatal_error)),
        "all_criteria_true": bool(all_criteria_true),
        "criteria_passed": "%d/%d" % (sum(
            1 for k in REQUIRED_CRITERIA if criteria.get(k) is True),
            len(REQUIRED_CRITERIA)),
        "criteria_fields_present": bool(criteria_present),
        "sections_recorded": sections_recorded,
        "criteria_method": (
            "exit 0 iff all sections recorded + all required criteria "
            "fields present + cleanup pins gone + no fatal error "
            "(brief T1); status=success additionally requires every "
            "criterion True, else complete_with_recorded_failures"),
        "receipt_json": str(RECEIPT_JSON),
        "receipt_txt": str(RECEIPT_TXT),
        "disclaimer": RULE9_DISCLAIMER}

    try:
        RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
        with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True,
                      default=_json_default)
            fh.write("\n")
        with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_summary(receipt))
    except Exception as exc:
        print("phase7e-rq4: RECEIPT WRITE FAILED %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
        return 1
    print("phase7e-rq4: status=%s rc=%d criteria=%s receipts=%s"
          % (status, exit_code, receipt["summary"]["criteria_passed"],
             RECEIPT_JSON), flush=True)
    return int(exit_code)


if __name__ == "__main__":
    raise SystemExit(main())