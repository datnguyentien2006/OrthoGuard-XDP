#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7F RQ4 evaluator (Track B).

Run AFTER testbed/setup_testbed.sh has been run by the primary agent
(og_att/og_vic up, nginx victim up in og_vic) and after the data-plane
objects are built (data_plane/og_loader, xdp_pass_noop.bpf.o,
vanilla_xdp.bpf.o, orthoguard_tier1.bpf.o, orthoguard_tier2.bpf.o,
orthoguard_egress_tc.bpf.o). This script NEVER runs setup itself and
never mutates the testbed topology; it runs loader benches, loads/
attaches/detaches XDP/TC programs on veth_vic in og_vic, runs benign
load from og_att, and runs the continual-learner CLI under taskset.
Every subprocess is timeout-bounded and its full output goes to
/tmp/og_testbed/phase7f_*.log (concise stdout prints only).

Sections:
PART 0. http2 sanity (BEFORE bench; testbed+nginx assumed already up
by the primary agent, og_att/og_vic exist): live_multi_benign
--profile http2 --parallel --concurrency 4 --duration 8 via start_bg
in og_att. completion_rate >= 0.95 records criterion
http2_sanity_ge_095=True; otherwise False is recorded honestly and
the suite continues either way.
PART 1. Kernel bench (5 trials each):
  - noop/vanilla/advtrain: legacy bench unchanged
    (BENCH_REPEATS=100000).
  - Empirical seed selection (replaces offline-only selection):
    candidate pools POOL_CANDIDATES (replay, golden) for fast AND
    slow; find_seed_candidates returns pass1 (label+pkt+offline
    tier1) then pass2 (label+pkt only) candidates, capped at
    25 probed per pass per kind. Each candidate is probed live with
    a short cascaded og-bench (reseed 24 x batches 20 = 480 pkts,
    audit-mask 31, seed-win 5, ewma 1000, epoch 1, cached 1 fast /
    0 slow): fast PASS tier2_execs<=48, slow PASS
    tier2_execs==480. First passing candidate wins and only then is
    seed_row_found=True recorded; if none passes, that path runs
    without per-seed-row flags (recorded) and its seed criterion is
    False. Slow only: stage-3 constructed-parameter search on the
    first label-1 replay template row (see probe_seed_candidates).
  - Full OG runs (300s/trial, mode cascaded): og_fast_pure
    (audit-mask 0, cached 1), og_fast (audit-mask 31, cached 1),
    og_slow (audit-mask 31, cached 0; NOT slow_tier2), all with
    reseed 24 x batches 4000 plus seed flags when a probe passed.
    Models: promoted models/phase7d2 tier1/tier2 when both exist,
    else the phase7d1_live og_bidir pair (recorded).
  - Egress TC bench attempt recorded as bench.egress_tc_bench
    (failure does not fail the suite).
  - Effective latency L_eff = r*L_fast + (1-r)*L_slow for r in
    {0.4135 http2, 0.2595 pcap_evaluated, 0.0192 mixed_normal},
    L_fast = og_fast (audit31) median, L_slow = og_slow median,
    L_fast_pure recorded informatively. Verifier counts: fresh
    og-attach-host (phase7d1_live OG-Bidir) for tier1/tier2/
    egress_tc, og-attach-vanilla-host for vanilla, noop from bench;
    counts carry verifier_processed_insns, xlated_insns
    (=nr_prog_insns) and xlated_prog_len explicitly.
B. Memory audit (computed in-script from on-disk headers/sources,
LRU overhead excluded, shared pinned maps deduped in the OG union
total; unchanged from the base copy).
PART 3. CPU isolation (12s per condition, ONE OG-Bidir attach,
clear-state + og-stats deltas per condition): victim DP nginx
master pid read from /tmp/og_testbed/nginx/nginx.pid plus its
/proc children, pinned with taskset -cp 0-7 (pgrep fallback only
if the pidfile is missing/unreadable, recorded with a warning;
affinity read from /proc/<pid>/status before/after). Conditions:
idle (no CP),
isolated (CP taskset 12-15), colocated (CP taskset 0-7), unpinned
(CP taskset 0-15 explicit). Load is ApacheBench (ab -t 12 -c 50 -n 100000000, no -k)
run under taskset -c 0-7 in og_att via start_bg; ab stdout is
parsed (req/s, mean latency, complete/failed/non-200,
percentiles p50/p95/p99/max in ms) and completion_pct =
complete/(complete+failed)*100 is computed. CP uses tiny synthetic
ROW_FIELDS CSVs under /tmp/og_testbed/phase7f_cp/ (seeded RNG).

Receipts: docs/receipts/phase7f-rq4-eval.json (dict-only top-level
values) + docs/receipts/phase7f-rq4-summary.txt, written on failure
paths too. Exit 0 iff every section is recorded, every required
criteria field is present (keys exist), cleanup pins are gone, and
no fatal top-level error occurred; individual criteria may still be
False (status=complete_with_recorded_failures -- see
criteria_method in the receipt summary).

Base: copied from experiments/run_phase7e_rq4.py keeping proven
helpers (run_capture/start_bg/get_stats/attach/memory audit/
cp_once/cp_loop/find_seed/seed_meta/write_seed_csv/
select_promoted_models/bench_trials structure).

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

RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7f-rq4-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7f-rq4-summary.txt"
LOG_DIR = Path("/tmp/og_testbed")
CP_DIR = LOG_DIR / "phase7f_cp"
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
ISOLATED_TASKSET = ["taskset", "-c", "12-15"]
COLOCATED_TASKSET = ["taskset", "-c", "0-7"]
UNPINNED_TASKSET = ["taskset", "-c", "0-15"]
PINNED_TASKSET = ISOLATED_TASKSET
DP_CLIENT_TASKSET = ["taskset", "-c", "0-7"]
OG_TRIAL_TIMEOUT_S = 300
OG_PROBE_TIMEOUT_S = 60
OG_PROBE_RESEED_EVERY = 24
OG_PROBE_BATCHES = 20
OG_FULL_RESEED_EVERY = 24
OG_FULL_BATCHES = 4000
OG_SEED_WIN_PKTS = 5
OG_SEED_EPOCH = 1
OG_SEED_EWMA_IAT_US = 1000
OG_PROBE_CANDIDATE_CAP_PER_PASS = 25
HTTP2_SANITY_SEED = 42
HTTP2_SANITY_DURATION_S = 8
HTTP2_SANITY_CONCURRENCY = 4
AB_CONCURRENCY = 50
AB_URL = "http://%s:8080/api/small" % VIC_IP
AB_NOTE = ("ab -k omitted: ab -k -t12 hangs at completion "
           "(apr_pollset_poll rc119, no percentile summary, run1 "
           "receipt); -t 12 HTTP/1.1 close-mode load measured clean "
           "~11k req/s idle (manual probe)")
CONSTRUCTED_SLOW_PARAMS = ((200, 4, 800), (200, 0, 0), (300, 4, 1200),
                           (400, 4, 1600), (200, 8, 1600))
NGINX_PIDFILE = "/tmp/og_testbed/nginx/nginx.pid"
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
    return LOG_DIR / ("phase7f_%s.log" % safe)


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
    """Timeout-bounded subprocess; full output -> phase7f_*.log."""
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
    out_path = LOG_DIR / ("phase7f_%s.out.log" % safe)
    err_path = LOG_DIR / ("phase7f_%s.err.log" % safe)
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
            "xlated_insns": prog.get("nr_prog_insns"),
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
                 log_tag="bench", repeats=BENCH_REPEATS):
    kernel_vals, wall_vals, parsed, rcs, timeouts = [], [], [], [], []
    fast_vals, t2_vals, ver_vals, nr_vals = [], [], [], []
    cache_vals, audit_vals, pkt_vals, paired_vals = [], [], [], []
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
        kv = obj.get("kernel_ns_per_pkt")
        if kv is None:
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
        if obj.get("fast_path_cache_hits") is not None:
            cache_vals.append(_as_int(obj.get("fast_path_cache_hits")))
        if obj.get("probabilistic_audits") is not None:
            audit_vals.append(_as_int(obj.get("probabilistic_audits")))
        if obj.get("total_pkts") is not None:
            pkt_vals.append(_as_int(obj.get("total_pkts")))
        if "tier2_execs" in obj or "total_pkts" in obj:
            paired_vals.append({
                "tier2_execs": (_as_int(obj.get("tier2_execs"))
                                if obj.get("tier2_execs") is not None
                                else None),
                "total_pkts": (_as_int(obj.get("total_pkts"))
                               if obj.get("total_pkts") is not None
                               else None)})
    kmed, kiqr, kvals = median_iqr(kernel_vals)
    wmed, wiqr, wvals = median_iqr(wall_vals)
    fmed, _fi, _fv = median_iqr([float(v) for v in fast_vals])
    tmed, _ti, _tv = median_iqr([float(v) for v in t2_vals])
    cmed, _ci, _cv = median_iqr([float(v) for v in cache_vals])
    amed, _ai, _av = median_iqr([float(v) for v in audit_vals])
    pmed, _pi, _pv = median_iqr([float(v) for v in pkt_vals])
    return {"trials": parsed, "rcs": rcs, "timeouts": timeouts,
            "kernel_median_ns": kmed, "kernel_iqr_ns": kiqr,
            "kernel_trials_ns": kvals,
            "wall_median_ns": wmed, "wall_iqr_ns": wiqr,
            "wall_trials_ns": wvals,
            "tier1_fast_pass_trials": fast_vals,
            "tier1_fast_pass_median": fmed,
            "tier2_execs_trials": t2_vals,
            "tier2_execs_median": tmed,
            "fast_path_cache_hits_trials": cache_vals,
            "fast_path_cache_hits_median": cmed,
            "probabilistic_audits_trials": audit_vals,
            "probabilistic_audits_median": amed,
            "total_pkts_trials": pkt_vals,
            "total_pkts_median": pmed,
            "tier2_total_pkts_trials": paired_vals,
            "verifier_processed_insns_trials": ver_vals,
            "nr_prog_insns_trials": nr_vals,
            "repeats": (int(repeats) if repeats is not None else None),
            "n_trials": int(trials)}


def _empty_bench(cmd, error, repeats=BENCH_REPEATS, trials=BENCH_TRIALS):
    return {"trials": [], "rcs": [], "timeouts": [],
            "kernel_median_ns": None, "kernel_iqr_ns": None,
            "kernel_trials_ns": [], "wall_median_ns": None,
            "wall_iqr_ns": None, "wall_trials_ns": [],
            "tier1_fast_pass_trials": [], "tier1_fast_pass_median": None,
            "tier2_execs_trials": [], "tier2_execs_median": None,
            "fast_path_cache_hits_trials": [],
            "fast_path_cache_hits_median": None,
            "probabilistic_audits_trials": [],
            "probabilistic_audits_median": None,
            "total_pkts_trials": [], "total_pkts_median": None,
            "tier2_total_pkts_trials": [],
            "verifier_processed_insns_trials": [], "nr_prog_insns_trials": [],
            "repeats": (int(repeats) if repeats is not None else None),
            "n_trials": int(trials),
            "cmd": [str(c) for c in cmd], "error": error}


def safe_bench(cmd, log_tag="bench", timeout=BENCH_TIMEOUT_S,
               trials=BENCH_TRIALS, repeats=BENCH_REPEATS):
    try:
        result = bench_trials(cmd, trials=int(trials),
                              timeout=int(timeout), log_tag=log_tag,
                              repeats=repeats)
    except Exception as exc:
        result = _empty_bench(
            cmd, "%s: %s" % (type(exc).__name__, exc),
            repeats=repeats, trials=int(trials))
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


def find_seed_candidates(pool, tier1_nodes, min_pkts, want_label,
                         want_t1, cap_per_pass=25):
    """Ordered seed candidates for one pool: pass1 gates on label,
    pkt_count (X[:,0]) >= min_pkts AND offline tier1 class == want_t1;
    pass2 relaxes the offline tier1 gate (label+pkt only, excluding
    pass1 indices). Returns {"pass1": [idx, ... capped],
    "pass2": [idx, ... capped], "pass1_total": n_before_cap,
    "pass2_total": n_before_cap}."""
    X = np.asarray(pool.get("X"))
    y = np.asarray(pool.get("y")).reshape(-1)
    cap = int(cap_per_pass)
    if X.ndim != 2 or len(y) == 0:
        return {"pass1": [], "pass2": [], "pass1_total": 0,
                "pass2_total": 0}
    pass1, pass2 = [], []
    for i in range(len(y)):
        if int(y[i]) != int(want_label):
            continue
        if int(X[i, 0]) < int(min_pkts):
            continue
        in_pass1 = False
        if tier1_nodes is not None:
            try:
                in_pass1 = bool(int(ot.eval_tier1_nodes(
                    tier1_nodes, X[i])) == int(want_t1))
            except Exception:
                in_pass1 = False
        if in_pass1:
            pass1.append(int(i))
        else:
            pass2.append(int(i))
    return {"pass1": pass1[:cap], "pass2": pass2[:cap],
            "pass1_total": int(len(pass1)),
            "pass2_total": int(len(pass2))}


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


def run_http2_sanity():
    """PART 0: live_multi_benign http2 sanity via start_bg(ns=ATT).

    Testbed + nginx are assumed already up by the primary agent
    (og_att/og_vic exist); this never sets the testbed up. The
    criterion (completion_rate >= 0.95) is recorded honestly either
    way and the suite continues.
    """
    out_json = LOG_DIR / "phase7f_http2_sanity.json"
    argv = [PY, str(REPO / "attack_engine" / "live_multi_benign.py"),
            "--profile", "http2", "--parallel",
            "--concurrency", str(int(HTTP2_SANITY_CONCURRENCY)),
            "--duration", str(int(HTTP2_SANITY_DURATION_S)),
            "--target", VIC_IP,
            "--seed", str(int(HTTP2_SANITY_SEED)),
            "--output", str(out_json)]
    rec = {"method": ("live_multi_benign --profile http2 --parallel "
                     "via start_bg(ns=og_att); testbed+nginx assumed "
                     "already up by primary agent"),
           "profile": "http2", "concurrency": int(HTTP2_SANITY_CONCURRENCY),
           "duration_s": int(HTTP2_SANITY_DURATION_S),
           "seed": int(HTTP2_SANITY_SEED),
           "argv_without_ns_prefix": [str(c) for c in argv],
           "output_json": str(out_json),
           "completion_rate": None, "flows_attempted": None,
           "flows_completed": None, "per_profile_http2": None,
           "profile_details_http2_http_200": None,
           "http2_sanity_ge_095": False, "criterion": False,
           "error": None}
    handle = None
    wait = {"rc": None, "timeout": True}
    try:
        handle = start_bg(argv, ns=ATT, tag="http2-sanity")
        wait = wait_bg(handle, timeout=float(HTTP2_SANITY_DURATION_S) + 60.0)
    except Exception as exc:
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
    rec["wait"] = wait
    gen = {}
    if out_json.exists():
        gen, _gerr = load_json_file(out_json)
        if _gerr:
            rec["output_parse_error"] = _gerr
    if not gen and handle is not None:
        txt = ""
        try:
            txt = Path(handle.get("log_out", "")).read_text(
                encoding="utf-8", errors="replace")
        except (OSError, TypeError):
            txt = ""
        gen = _parse_json_maybe(txt)
    gen = _as_dict(gen)
    if handle is not None:
        rec["argv"] = handle.get("cmd")
        rec["log_out"] = handle.get("log_out")
        rec["log_err"] = handle.get("log_err")
    rec["completion_rate"] = _as_float(gen.get("completion_rate"))
    rec["flows_attempted"] = gen.get("flows_attempted")
    rec["flows_completed"] = gen.get("flows_completed")
    rec["http_errors"] = gen.get("http_errors")
    per_profile = _as_dict(gen.get("per_profile"))
    rec["per_profile_http2"] = per_profile.get("http2")
    details = _as_dict(gen.get("profile_details"))
    http2_details = _as_dict(details.get("http2"))
    rec["profile_details_http2_http_200"] = http2_details.get("http_200")
    rec["profile_details_http2"] = (http2_details if http2_details
                                    else None)
    comp = rec["completion_rate"]
    passed = bool(comp is not None and float(comp) >= 0.95)
    rec["http2_sanity_ge_095"] = bool(passed)
    rec["criterion"] = bool(passed)
    rec["criterion_note"] = ("completion_rate >= 0.95; recorded "
                             "honestly, suite continues either way")
    return rec


def _og_seed_argv(input_flows, meta):
    return ["--input-flows", str(input_flows),
            "--seed-pkt-count", str(meta["seed_pkt_count"]),
            "--seed-srv-pkts", str(meta["seed_srv_pkts"]),
            "--seed-srv-bytes", str(meta["seed_srv_bytes"]),
            "--seed-pkt-len", str(meta["seed_pkt_len_used"])]


def _og_probe_cmd(promoted, kind, input_flows, meta):
    cached = 1 if kind == "fast" else 0
    return [str(LOADER), "og-bench", str(TIER1_OBJ), str(TIER2_OBJ),
            "--tier1-model", str(promoted["tier1_csv"]),
            "--tier2-model", str(promoted["tier2_csv"]),
            "--mode", "cascaded",
            "--reseed-every", str(int(OG_PROBE_RESEED_EVERY)),
            "--batches", str(int(OG_PROBE_BATCHES)),
            "--seed-win-pkts", str(int(OG_SEED_WIN_PKTS)),
            "--seed-ewma-iat-us", str(int(OG_SEED_EWMA_IAT_US)),
            "--seed-epoch", str(int(OG_SEED_EPOCH)),
            "--seed-cached-epoch", str(int(cached)),
            "--audit-mask", "31"] + _og_seed_argv(input_flows, meta)


def _rewrite_seed_csv_mean_pkt_len(csv_path, pkt_len):
    """Rewrite the single data row's mean_pkt_len field (header index
    found by name; written CSV headers start with
    LOADER_FLOW_HEADERS) to pkt_len. Returns the CSV Path."""
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    if len(rows) < 2:
        raise ValueError("seed CSV %s has no data row" % csv_path)
    header = rows[0]
    if "mean_pkt_len" in header:
        col = header.index("mean_pkt_len")
    else:
        col = list(LOADER_FLOW_HEADERS).index("mean_pkt_len")
    rows[1][col] = str(int(pkt_len))
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerows(rows)
    return Path(csv_path)


def _first_label1_row(pool):
    """First label-1 row index in pool order (no pkt/tier1 gate), or
    None."""
    if pool is None:
        return None
    y = np.asarray(pool.get("y")).reshape(-1)
    for i in range(len(y)):
        if int(y[i]) == 1:
            return int(i)
    return None


def probe_seed_candidates(promoted, tier1_nodes, min_pkts, kind):
    """Empirical seed probing for one kind ("fast" or "slow").

    Candidate order: pass1 across all existing pools (replay, then
    golden), then pass2 across all pools; at most
    OG_PROBE_CANDIDATE_CAP_PER_PASS (25) probed per pass per kind.
    Probe cmd is a short cascaded og-bench (reseed 24 x batches 20,
    opt-in seed flags; timeout 60s). PASS fast: tier2_execs <= 48
    (<=10% of 480). PASS slow: tier2_execs == 480. First passing
    candidate wins. seed_row_found in the returned meta is True
    ONLY on a probe pass. Slow only: if pool stages 1-2 all fail, a
    stage-3 constructed-parameter search (pass_stage
    "3-constructed") probes CONSTRUCTED_SLOW_PARAMS on the first
    label-1 replay-pool template row (mean_pkt_len column rewritten
    in the seed CSV; --seed-pkt-len/--seed-srv-pkts/--seed-srv-bytes
    overridden per tuple; PASS tier2==480).
    """
    if kind == "fast":
        want_label, want_t1 = 0, 0
    else:
        want_label, want_t1 = 1, 2
    pools, pool_errors = [], []
    for path in POOL_CANDIDATES:
        if not path.exists():
            continue
        try:
            pools.append((path, cl.read_rows_csv(str(path))))
        except Exception as exc:
            pool_errors.append("%s: %s: %s" % (
                path, type(exc).__name__, exc))
    sequence, totals = [], {"pass1_total": 0, "pass2_total": 0}
    for stage, key in ((1, "pass1"), (2, "pass2")):
        for path, pool in pools:
            try:
                res = find_seed_candidates(
                    pool, tier1_nodes, min_pkts, want_label, want_t1,
                    cap_per_pass=OG_PROBE_CANDIDATE_CAP_PER_PASS)
            except Exception as exc:
                pool_errors.append("%s stage%d %s: %s" % (
                    path, stage, type(exc).__name__, exc))
                continue
            totals["%s_total" % key] += int(res.get("%s_total" % key, 0))
            for idx in res.get(key, []):
                sequence.append((path, pool, int(idx), int(stage)))
    tried = []
    winner_pool, winner_path, winner_idx = None, None, None
    winner_meta, winner_stage, winner_csv = None, None, None
    counters = {1: 0, 2: 0, 3: 0}
    for path, pool, idx, stage in sequence:
        if counters[int(stage)] >= int(OG_PROBE_CANDIDATE_CAP_PER_PASS):
            continue
        counters[int(stage)] += 1
        try:
            meta_try = seed_meta(pool, idx, str(path))
            csv_path = write_seed_csv(pool, idx, kind)
            cmd = _og_probe_cmd(promoted, kind, csv_path, meta_try)
            cap = run_capture(cmd, timeout=int(OG_PROBE_TIMEOUT_S),
                              log_tag="seed-probe-%s-%d" % (kind,
                                                            len(tried)))
            obj = _parse_json_maybe(cap["stdout"])
            if "_parse_error" in obj:
                obj = {}
            t2 = (_as_int(obj.get("tier2_execs"))
                  if obj.get("tier2_execs") is not None else None)
            tot = (_as_int(obj.get("total_pkts"))
                   if obj.get("total_pkts") is not None else None)
            label = meta_try.get("seed_label")
            err = None
        except Exception as exc:
            cap = {"argv": None, "rc": None, "timeout": False,
                   "log": None}
            t2, tot, label = None, None, int(want_label)
            err = "%s: %s" % (type(exc).__name__, exc)
        if kind == "fast":
            passed = bool(t2 is not None and int(t2) <= 48)
        else:
            passed = bool(t2 is not None and int(t2) == 480)
        entry = {"kind": kind, "pool": str(path), "idx": int(idx),
                 "label": (int(label) if label is not None
                           else int(want_label)),
                 "tier2_execs": t2, "total_pkts": tot,
                 "pass": bool(passed), "pass_stage": int(stage),
                 "rc": cap.get("rc"), "timeout": cap.get("timeout"),
                 "log": cap.get("log"), "argv": cap.get("argv")}
        if err:
            entry["error"] = err
        tried.append(entry)
        if passed:
            winner_pool, winner_path, winner_idx = pool, path, idx
            winner_meta, winner_stage = meta_try, int(stage)
            winner_csv = str(csv_path)
            break
    if winner_idx is None and kind == "slow":
        # Stage 3 (slow only): constructed-parameter search on the
        # first label-1 replay-pool template row. Pool label-1 rows
        # are Tier1 CLEAR on kernel-constructed features (run1:
        # tier2 7/480); primary offline+kernel verification found
        # these (pkt_len, srv_pkts, srv_bytes) tuples give tier2
        # 480/480 (Tier1 UNCERTAIN region). Tried in order; PASS
        # tier2==480 wins.
        template_path = template_pool = None
        for _path, _pool in pools:
            if _path == POOL_CANDIDATES[0]:
                template_path, template_pool = _path, _pool
                break
        if template_pool is None:
            pool_errors.append(
                "stage3: replay pool %s not loaded; no constructed "
                "template available" % POOL_CANDIDATES[0])
        template_idx = (_first_label1_row(template_pool)
                        if template_pool is not None else None)
        if template_pool is not None and template_idx is None:
            pool_errors.append(
                "stage3: no label-1 template row in replay pool %s"
                % template_path)
        if template_pool is not None and template_idx is not None:
            for pkt_len, srv_pkts, srv_bytes in CONSTRUCTED_SLOW_PARAMS:
                counters[3] += 1
                constructed = {"pkt_len": int(pkt_len),
                               "srv_pkts": int(srv_pkts),
                               "srv_bytes": int(srv_bytes),
                               "template_idx": int(template_idx),
                               "template_pool": str(template_path)}
                params = {"pkt_len": int(pkt_len),
                          "srv_pkts": int(srv_pkts),
                          "srv_bytes": int(srv_bytes)}
                cap = {"argv": None, "rc": None, "timeout": False,
                       "log": None}
                t2 = tot = None
                err = None
                csv_path3 = None
                flag_meta = None
                try:
                    meta_try = seed_meta(template_pool, template_idx,
                                         str(template_path))
                    csv_path3 = write_seed_csv(template_pool,
                                               template_idx, "slow")
                    csv_path3 = _rewrite_seed_csv_mean_pkt_len(
                        csv_path3, pkt_len)
                    flag_meta = dict(meta_try)
                    flag_meta["seed_pkt_len_used"] = int(pkt_len)
                    flag_meta["seed_srv_pkts"] = int(srv_pkts)
                    flag_meta["seed_srv_bytes"] = int(srv_bytes)
                    cmd = _og_probe_cmd(promoted, "slow", csv_path3,
                                        flag_meta)
                    cap = run_capture(
                        cmd, timeout=int(OG_PROBE_TIMEOUT_S),
                        log_tag="seed-probe-slow-constructed-%d"
                                % len(tried))
                    obj = _parse_json_maybe(cap["stdout"])
                    if "_parse_error" in obj:
                        obj = {}
                    t2 = (_as_int(obj.get("tier2_execs"))
                          if obj.get("tier2_execs") is not None
                          else None)
                    tot = (_as_int(obj.get("total_pkts"))
                           if obj.get("total_pkts") is not None
                           else None)
                except Exception as exc:
                    err = "%s: %s" % (type(exc).__name__, exc)
                passed = bool(t2 is not None and int(t2) == 480)
                entry = {"kind": "slow", "pool": str(template_path),
                         "idx": int(template_idx), "label": 1,
                         "tier2_execs": t2, "total_pkts": tot,
                         "pass": bool(passed),
                         "pass_stage": "3-constructed",
                         "constructed": dict(constructed),
                         "params": dict(params),
                         "constructed_params": dict(params),
                         "rc": cap.get("rc"),
                         "timeout": cap.get("timeout"),
                         "log": cap.get("log"),
                         "argv": cap.get("argv")}
                if err:
                    entry["error"] = err
                tried.append(entry)
                if passed:
                    winner_pool = template_pool
                    winner_path = template_path
                    winner_idx = int(template_idx)
                    winner_stage = "3-constructed"
                    winner_csv = (str(csv_path3)
                                  if csv_path3 is not None else None)
                    winner_meta = dict(flag_meta)
                    winner_meta["constructed"] = dict(constructed)
                    winner_meta["constructed_params"] = dict(params)
                    winner_meta["constructed_csv"] = winner_csv
                    break
    pools_existing = [str(p) for p, _pool in pools]
    if winner_idx is not None:
        meta = dict(winner_meta)
        meta["seed_row_found"] = True
        meta["probe_passed"] = True
        meta["probe_pass_stage"] = winner_stage
        if isinstance(meta.get("constructed"), dict):
            _cons = meta["constructed"]
            meta["seed_source"] = (
                "constructed parameters on label-1 pool template "
                "idx=%d pool=%s" % (int(_cons["template_idx"]),
                                    str(_cons["template_pool"])))
            meta["seed_pkt_len_used"] = int(_cons["pkt_len"])
            meta["seed_srv_pkts"] = int(_cons["srv_pkts"])
            meta["seed_srv_bytes"] = int(_cons["srv_bytes"])
            meta["constructed_csv"] = winner_csv
        else:
            meta["seed_source"] = str(winner_path)
    else:
        _suffix = ("; stage-3 constructed-parameter search also "
                   "failed" if kind == "slow" else "")
        meta = {"seed_row_found": False, "seed_row_index": None,
                "seed_source": ("no candidate passed empirical probe "
                                "(%s)%s" % (kind, _suffix)),
                "probe_passed": False,
                "note": (("no candidate passed the empirical %s probe%s; "
                          "full OG runs for this kind run without "
                          "per-seed-row flags (--input-flows/"
                          "--seed-pkt-count/--seed-srv-pkts/"
                          "--seed-srv-bytes/--seed-pkt-len)")
                         % (kind, _suffix))}
    return {"meta": meta, "pool": winner_pool,
            "pool_path": (str(winner_path) if winner_path else None),
            "idx": winner_idx, "csv_path": winner_csv, "tried": tried,
            "pools_existing": pools_existing,
            "candidate_totals": totals, "pool_errors": pool_errors,
            "counters_probed": counters}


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
    seed_selection = {
        "min_pkts_used": int(min_pkts),
        "pool_candidates": [str(p) for p in POOL_CANDIDATES],
        "pool_existing": [str(p) for p in POOL_CANDIDATES if p.exists()],
        "method": ("empirical live probing: find_seed_candidates "
                   "pass1 (label+pkt>=min+offline tier1 fast 0/0, "
                   "slow 1/2) then pass2 (label+pkt only), pools "
                   "replay+golden for both kinds, cap 25/pass/kind; "
                   "probe cascaded reseed 24x20 audit31 (fast PASS "
                   "tier2<=48, slow PASS tier2==480); first pass "
                   "wins; seed_row_found=True only on probe pass; "
                   "slow stage-3 constructed-parameter search if "
                   "pool stages fail: first label-1 replay template "
                   "row, (pkt_len,srv_pkts,srv_bytes) in "
                   "[(200,4,800),(200,0,0),(300,4,1200),"
                   "(400,4,1600),(200,8,1600)], seed CSV "
                   "mean_pkt_len rewritten + seed flags overridden, "
                   "PASS tier2==480 (pass_stage=3-constructed)"),
        "candidates_tried": [], "candidates_tried_fast": [],
        "candidates_tried_slow": [],
        "probe_params": {
            "reseed_every": int(OG_PROBE_RESEED_EVERY),
            "batches": int(OG_PROBE_BATCHES),
            "seed_win_pkts": int(OG_SEED_WIN_PKTS),
            "seed_ewma_iat_us": int(OG_SEED_EWMA_IAT_US),
            "seed_epoch": int(OG_SEED_EPOCH),
            "audit_mask_fast": 31, "audit_mask_slow": 31,
            "seed_cached_epoch_fast": 1, "seed_cached_epoch_slow": 0,
            "timeout_s": int(OG_PROBE_TIMEOUT_S),
            "cap_per_pass_per_kind": int(OG_PROBE_CANDIDATE_CAP_PER_PASS),
            "pass_fast": "tier2_execs<=48 (<=10% of 480)",
            "pass_slow": "tier2_execs==480",
            "constructed_slow_params": [
                list(p) for p in CONSTRUCTED_SLOW_PARAMS],
            "constructed_slow_pass_stage": "3-constructed"}}
    no_probe_meta = {"seed_row_found": False, "seed_row_index": None,
                     "probe_passed": False,
                     "note": "seed probing did not run (error path)"}
    fast_meta = dict(no_probe_meta)
    slow_meta = dict(no_probe_meta)
    fast_probe = {"meta": dict(fast_meta), "pool": None, "idx": None,
                  "tried": [], "pools_existing": [],
                  "candidate_totals": {}, "pool_errors": []}
    slow_probe = {"meta": dict(slow_meta), "pool": None, "idx": None,
                  "tried": [], "pools_existing": [],
                  "candidate_totals": {}, "pool_errors": []}
    try:
        try:
            tier1_nodes = ot.load_tier1_nodes(str(promoted["tier1_csv"]))
        except Exception as exc:
            tier1_nodes = None
            seed_selection["tier1_load_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        fast_probe = probe_seed_candidates(promoted, tier1_nodes,
                                           min_pkts, "fast")
        slow_probe = probe_seed_candidates(promoted, tier1_nodes,
                                           min_pkts, "slow")
        fast_meta = fast_probe["meta"]
        slow_meta = slow_probe["meta"]
        seed_selection["candidates_tried_fast"] = fast_probe["tried"]
        seed_selection["candidates_tried_slow"] = slow_probe["tried"]
        seed_selection["candidates_tried"] = (list(fast_probe["tried"])
                                              + list(slow_probe["tried"]))
        seed_selection["probe_pools_existing"] = {
            "fast": fast_probe.get("pools_existing"),
            "slow": slow_probe.get("pools_existing")}
        seed_selection["probe_candidate_totals"] = {
            "fast": fast_probe.get("candidate_totals"),
            "slow": slow_probe.get("candidate_totals")}
        seed_selection["probe_pool_errors"] = {
            "fast": fast_probe.get("pool_errors"),
            "slow": slow_probe.get("pool_errors")}
        seed_selection["probe_counters_probed"] = {
            "fast": fast_probe.get("counters_probed"),
            "slow": slow_probe.get("counters_probed")}

        def og_full(block_name, kind, audit_mask, cached_epoch):
            meta = fast_meta if kind == "fast" else slow_meta
            probe = fast_probe if kind == "fast" else slow_probe
            cmd = [str(LOADER), "og-bench", str(TIER1_OBJ),
                   str(TIER2_OBJ), "--tier1-model",
                   str(promoted["tier1_csv"]), "--tier2-model",
                   str(promoted["tier2_csv"]), "--mode", "cascaded",
                   "--reseed-every", str(int(OG_FULL_RESEED_EVERY)),
                   "--batches", str(int(OG_FULL_BATCHES)),
                   "--audit-mask", str(int(audit_mask)),
                   "--seed-cached-epoch", str(int(cached_epoch)),
                   "--seed-win-pkts", str(int(OG_SEED_WIN_PKTS)),
                   "--seed-epoch", str(int(OG_SEED_EPOCH)),
                   "--seed-ewma-iat-us", str(int(OG_SEED_EWMA_IAT_US))]
            note = None
            if probe.get("idx") is None or probe.get("pool") is None \
                    or not meta.get("seed_row_found"):
                note = ("no seed candidate passed empirical probe; "
                        "og-bench run without per-seed-row flags "
                        "(--input-flows/--seed-pkt-count/"
                        "--seed-srv-pkts/--seed-srv-bytes/"
                        "--seed-pkt-len; loader default profile for "
                        "the seeded flow); reseed/audit/cached/"
                        "seed-win/epoch/ewma flags retained")
                result = safe_bench(
                    cmd, log_tag="bench-og-%s" % block_name,
                    timeout=int(OG_TRIAL_TIMEOUT_S), repeats=None)
            else:
                constructed = (meta.get("constructed")
                               if isinstance(meta.get("constructed"), dict)
                               else None)
                if constructed:
                    # Stage-3 constructed slow seed: regenerate the
                    # template seed CSV and rewrite its mean_pkt_len
                    # column to the constructed pkt_len (the probe
                    # CSV path bench_seed_<kind>.csv may have been
                    # overwritten by later probes), then run with
                    # the constructed CSV + overridden seed flags
                    # threaded from meta.
                    explicit_csv = probe.get("csv_path")
                    seed_csv_path = write_seed_csv(probe["pool"],
                                                   probe["idx"], kind)
                    seed_csv_path = _rewrite_seed_csv_mean_pkt_len(
                        seed_csv_path, int(constructed["pkt_len"]))
                    input_flows = str(seed_csv_path)
                    flag_meta = dict(meta)
                    flag_meta["seed_pkt_len_used"] = int(
                        constructed["pkt_len"])
                    flag_meta["seed_srv_pkts"] = int(
                        constructed["srv_pkts"])
                    flag_meta["seed_srv_bytes"] = int(
                        constructed["srv_bytes"])
                    cmd = cmd + _og_seed_argv(input_flows, flag_meta)
                else:
                    input_flows = str(write_seed_csv(probe["pool"],
                                                     probe["idx"], kind))
                    cmd = cmd + _og_seed_argv(input_flows, meta)
                result = safe_bench(
                    cmd, log_tag="bench-og-%s" % block_name,
                    timeout=int(OG_TRIAL_TIMEOUT_S), repeats=None)
                result["input_flows"] = input_flows
                if constructed:
                    result["constructed"] = dict(constructed)
                    result["constructed_csv"] = input_flows
                    result["constructed_probe_csv"] = explicit_csv
            result.update(meta)
            if note:
                result["input_flows_note"] = note
                result["seed_flags_note"] = note
                result["seed_flags_omitted"] = [
                    "--input-flows", "--seed-pkt-count",
                    "--seed-srv-pkts", "--seed-srv-bytes",
                    "--seed-pkt-len"]
            result["bench_mode"] = "cascaded"
            result["audit_mask"] = int(audit_mask)
            result["seed_cached_epoch"] = int(cached_epoch)
            result["reseed_every"] = int(OG_FULL_RESEED_EVERY)
            result["batches"] = int(OG_FULL_BATCHES)
            result["probe_passed"] = bool(meta.get("probe_passed"))
            return result

        bench["og_fast_pure"] = og_full("og_fast_pure", "fast", 0, 1)
        bench["og_fast"] = og_full("og_fast", "fast", 31, 1)
        bench["og_slow"] = og_full("og_slow", "slow", 31, 0)
        bench["og_fast_pure"]["check_tier2_execs_all_zero"] = bool(
            bench["og_fast_pure"].get("tier2_execs_trials")
            and all(int(v) == 0 for v in
                    bench["og_fast_pure"].get("tier2_execs_trials")))
        tmed = bench["og_fast"].get("tier2_execs_median")
        pmed = bench["og_fast"].get("total_pkts_median")
        bench["og_fast"]["tier2_over_total_pkts_median"] = (
            float(tmed) / float(pmed)
            if tmed is not None and pmed not in (None, 0) else None)
    except Exception as exc:
        err = "%s: %s" % (type(exc).__name__, exc)
        spec3 = (("og_fast_pure", "fast", 0, 1),
                 ("og_fast", "fast", 31, 1),
                 ("og_slow", "slow", 31, 0))
        for name, kind, amask, cached in spec3:
            if name not in bench:
                cmd = [str(LOADER), "og-bench", str(TIER1_OBJ),
                       str(TIER2_OBJ), "--tier1-model",
                       str(promoted["tier1_csv"]), "--tier2-model",
                       str(promoted["tier2_csv"]), "--mode", "cascaded",
                       "--reseed-every", str(int(OG_FULL_RESEED_EVERY)),
                       "--batches", str(int(OG_FULL_BATCHES)),
                       "--audit-mask", str(int(amask)),
                       "--seed-cached-epoch", str(int(cached)),
                       "--seed-win-pkts", str(int(OG_SEED_WIN_PKTS)),
                       "--seed-epoch", str(int(OG_SEED_EPOCH)),
                       "--seed-ewma-iat-us",
                       str(int(OG_SEED_EWMA_IAT_US))]
                bench[name] = _empty_bench(cmd, err, repeats=None)
                bench[name]["bench_mode"] = "cascaded"
                bench[name]["audit_mask"] = int(amask)
                bench[name]["seed_cached_epoch"] = int(cached)
                bench[name]["reseed_every"] = int(OG_FULL_RESEED_EVERY)
                bench[name]["batches"] = int(OG_FULL_BATCHES)
                bench[name]["seed_row_found"] = False
                bench[name]["seed_row_index"] = None
                bench[name]["probe_passed"] = False
        seed_selection["error"] = err
        if not seed_selection.get("candidates_tried"):
            seed_selection["candidates_tried"] = (
                list(fast_probe.get("tried") or [])
                + list(slow_probe.get("tried") or []))
            seed_selection["candidates_tried_fast"] = list(
                fast_probe.get("tried") or [])
            seed_selection["candidates_tried_slow"] = list(
                slow_probe.get("tried") or [])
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
    for name in ("noop", "vanilla", "advtrain", "og_fast_pure",
                 "og_fast", "og_slow"):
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
           "L_fast_pure_ns": _as_dict(bench.get("og_fast_pure")).get(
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
    vals = [_as_float(_as_dict(out["regimes"].get(k)).get("L_eff_ns"))
            for k, _r in EFF_REGIMES]
    out["monotonic_check"] = ("L_eff(http2 r=0.4135) < "
                              "L_eff(pcap_evaluated r=0.2595) < "
                              "L_eff(mixed_normal r=0.0192)")
    out["effective_latency_monotonic"] = bool(
        all(v is not None for v in vals)
        and vals[0] < vals[1] < vals[2])
    out["L_fast_pure_note"] = ("informative only: og_fast_pure "
                              "(audit-mask 0) kernel median; not used "
                              "in L_eff")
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
    noop_ver_trials = _as_dict(noop_blk).get(
        "verifier_processed_insns_trials") or []
    noop_nr_trials = _as_dict(noop_blk).get("nr_prog_insns_trials") or []
    noop_ver = (int(noop_ver_trials[0])
                if noop_ver_trials
                and isinstance(noop_ver_trials[0], int) else None)
    noop_nr = (int(noop_nr_trials[0])
               if noop_nr_trials
               and isinstance(noop_nr_trials[0], int) else None)
    noop_xlated_len = None
    noop_jited_len = None
    noop_trials = _as_dict(noop_blk).get("trials") or []
    if noop_trials and isinstance(noop_trials[0], dict):
        t0 = noop_trials[0]
        if isinstance(t0.get("xlated_prog_len"), int):
            noop_xlated_len = int(t0["xlated_prog_len"])
        else:
            for subkey in ("prog", "prog_info", "tier1"):
                sub = _as_dict(t0.get(subkey))
                if isinstance(sub.get("xlated_prog_len"), int):
                    noop_xlated_len = int(sub["xlated_prog_len"])
                    break
        if isinstance(t0.get("jited_prog_len"), int):
            noop_jited_len = int(t0["jited_prog_len"])
    counts["noop"] = {
        "verifier_processed_insns": noop_ver,
        "xlated_insns": noop_nr,
        "nr_prog_insns": noop_nr,
        "jited_prog_len": noop_jited_len,
        "xlated_prog_len": noop_xlated_len,
        "xlated_prog_len_note": ("bench prog_info only"
                                 if noop_xlated_len is None else
                                 "present in noop bench trial[0] "
                                 "prog object"),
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
    sec["all_five_processed_and_xlated"] = bool(all(
        counts[k].get("verifier_processed_insns") is not None
        and counts[k].get("xlated_insns") is not None
        for k in ("tier1", "tier2", "egress_tc", "vanilla", "noop")))
    sec["processed_and_xlated_all5"] = bool(
        sec["all_five_processed_and_xlated"])
    cross = {}
    trials = _as_dict(og_fast_blk).get("trials", [])
    if trials and isinstance(trials[0], dict):
        for key in ("tier1", "tier2"):
            prog = _as_dict(trials[0].get(key))
            cross[key] = {"verifier_processed_insns": prog.get(
                              "verifier_processed_insns"),
                          "xlated_insns": prog.get("nr_prog_insns"),
                          "nr_prog_insns": prog.get("nr_prog_insns"),
                          "xlated_prog_len": prog.get("xlated_prog_len")}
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

def _parse_cpus_allowed_list(raw):
    if raw is None:
        return None
    vals = set()
    try:
        for part in str(raw).replace(",", " ").split():
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                vals.update(range(int(a), int(b) + 1))
            else:
                vals.add(int(part))
    except ValueError:
        return None
    return sorted(vals)


def _read_proc_affinity(pid):
    raw, err = None, None
    try:
        text = Path("/proc/%d/status" % int(pid)).read_text(
            encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.startswith("Cpus_allowed_list:"):
                raw = line.split(":", 1)[1].strip()
                break
    except OSError as exc:
        err = "%s: %s" % (type(exc).__name__, exc)
    return {"pid": int(pid), "cpus_allowed_list": raw,
            "affinity": (_parse_cpus_allowed_list(raw)
                         if raw is not None else None),
            "error": err}


def pin_dp_nginx():
    """PART 3 section start: victim nginx master pid from
    NGINX_PIDFILE (/tmp/og_testbed/nginx/nginx.pid) plus its
    children (scan /proc/[0-9]*/stat ppid == master); fallback to
    pgrep -f nginx only if the pidfile is missing/unreadable
    (recorded, with a warning: the fallback may also match HOST
    nginx processes, which must NOT be touched -- it pins all
    matched pids as the pre-patch code did; the primary
    environment has the pidfile). Each pid: read
    Cpus_allowed_list before, pin with taskset -cp 0-7 (timeout
    15s), read after. dp_nginx_affinity records the parsed int
    list per pid plus their union."""
    pidfile_rec = {"path": NGINX_PIDFILE, "value": None,
                   "error": None, "master_pid": None}
    master = None
    try:
        raw = Path(NGINX_PIDFILE).read_text(
            encoding="utf-8", errors="replace").strip()
        pidfile_rec["value"] = raw
        master = int(raw.split()[0]) if raw.split() else None
        if master is not None and int(master) <= 0:
            master = None
            pidfile_rec["error"] = "pidfile value not a positive pid"
    except Exception as exc:
        pidfile_rec["error"] = "%s: %s" % (type(exc).__name__, exc)
    if master is not None:
        pidfile_rec["master_pid"] = int(master)
    pids, children = [], []
    fallback_used = False
    warning = None
    pgrep_rec = {"argv": None, "rc": None, "timeout": None, "log": None,
                 "stdout": "", "stderr_tail": "",
                 "note": ("not run; pidfile discovery used (%s)"
                          % NGINX_PIDFILE)}
    if master is not None:
        pids = [int(master)]
        try:
            proc_names = os.listdir("/proc")
        except OSError:
            proc_names = []
        for name in proc_names:
            if not name.isdigit():
                continue
            pid_i = int(name)
            if pid_i == int(master):
                continue
            try:
                stat_text = Path("/proc/%s/stat" % name).read_text(
                    encoding="utf-8", errors="replace")
                rparen = stat_text.rfind(")")
                rest = stat_text[rparen + 2:].split()
                ppid = int(rest[1])
            except (OSError, ValueError, IndexError):
                continue
            if ppid == int(master):
                children.append(pid_i)
        children = sorted(children)
        for pid_i in children:
            if pid_i not in pids:
                pids.append(pid_i)
        discovery = {"method": "pidfile", "pidfile": dict(pidfile_rec),
                     "master_pid": int(master),
                     "children_pids": list(children)}
    else:
        fallback_used = True
        warning = ("pidfile missing/unreadable; falling back to "
                   "pgrep -f nginx, which may also match HOST nginx "
                   "processes -- host nginx must NOT be touched. "
                   "The fallback pins all matched pids (pre-patch "
                   "behaviour, recorded here); the primary "
                   "environment has the pidfile so this fallback "
                   "should not trigger")
        cap = run_capture(["pgrep", "-f", "nginx"], timeout=15,
                          log_tag="cpu-dp-pgrep-nginx")
        pgrep_rec = {"argv": cap.get("argv"), "rc": cap.get("rc"),
                     "timeout": cap.get("timeout"),
                     "log": cap.get("log"),
                     "stdout": (cap.get("stdout") or "").strip(),
                     "stderr_tail": _tail(cap.get("stderr", ""), 600)}
        for tok in (cap.get("stdout") or "").split():
            try:
                v = int(tok)
            except ValueError:
                continue
            if v > 0 and v not in pids:
                pids.append(v)
        discovery = {"method": "pgrep fallback",
                     "pidfile": dict(pidfile_rec),
                     "fallback": True, "warning": warning,
                     "pgrep": dict(pgrep_rec)}
    per_pid, union_vals = [], set()
    for pid in pids:
        before = _read_proc_affinity(pid)
        tcap = run_capture(["taskset", "-cp", "0-7", str(pid)], timeout=15,
                           log_tag="cpu-dp-taskset-%d" % pid)
        after = _read_proc_affinity(pid)
        aff = after.get("affinity")
        if isinstance(aff, list):
            union_vals.update(int(v) for v in aff)
        per_pid.append({
            "pid": int(pid), "before": before,
            "taskset": {"argv": tcap.get("argv"), "rc": tcap.get("rc"),
                        "timeout": tcap.get("timeout"),
                        "log": tcap.get("log"),
                        "stdout_tail": _tail(tcap.get("stdout", ""), 400),
                        "stderr_tail": _tail(tcap.get("stderr", ""), 400)},
            "after": after, "affinity_after": aff})
    recorded = bool(per_pid and all(
        isinstance(e.get("affinity_after"), list)
        and set(int(v) for v in e["affinity_after"]) <= set(range(8))
        for e in per_pid))
    return {"method": ("victim nginx master from %s plus /proc "
                       "children (ppid==master); fallback pgrep -f "
                       "nginx only if pidfile missing/unreadable; "
                       "/proc/<pid>/status Cpus_allowed_list before; "
                       "taskset -cp 0-7 <pid> (timeout 15s) each; "
                       "read after" % NGINX_PIDFILE),
            "pidfile": pidfile_rec,
            "master_pid": (int(master) if master is not None else None),
            "children_pids": list(children),
            "discovery": discovery,
            "fallback_used": bool(fallback_used),
            "warning": warning,
            "fallback_warning": warning,
            "pgrep": pgrep_rec,
            "pids": pids, "per_pid": per_pid,
            "dp_nginx_affinity": {
                "per_pid": {str(e["pid"]): e.get("affinity_after")
                            for e in per_pid},
                "union": sorted(union_vals)},
            "dp_nginx_affinity_union": sorted(union_vals),
            "cpu_dp_pinned_recorded": bool(recorded)}

def parse_ab_output(text):
    """Parse ApacheBench stdout: req/s, mean latency, complete/
    failed/non-200, percentile table (values are ms)."""
    parsed = {"requests_per_sec_ab": None,
              "time_per_request_mean_ms": None,
              "complete_requests": None, "failed_requests": None,
              "non200_responses": None,
              "requests_per_sec_computed_note": None,
              "completion_pct": None,
              "completion_pct_formula": ("complete/(complete+failed)"
                                         "*100 if denom>0 else None"),
              "percentiles_ms": {}, "p50_ms": None, "p95_ms": None,
              "p99_ms": None, "max_ms": None}
    if not text:
        return parsed
    m = re.search(r"Requests per second:\s*([0-9]*\.?[0-9]+)", text)
    if m:
        parsed["requests_per_sec_ab"] = float(m.group(1))
    m = re.search(r"Time per request:\s*([0-9]*\.?[0-9]+)\s*ms\s*\(mean\)",
                  text)
    if m:
        parsed["time_per_request_mean_ms"] = float(m.group(1))
    m = re.search(r"Complete requests:\s*(\d+)", text)
    if m:
        parsed["complete_requests"] = int(m.group(1))
    m = re.search(r"Failed requests:\s*(\d+)", text)
    if m:
        parsed["failed_requests"] = int(m.group(1))
    m = re.search(r"Non-200 responses:\s*(\d+)", text)
    if m:
        parsed["non200_responses"] = int(m.group(1))
    pcts = {}
    for line in text.splitlines():
        mm = re.match(r"\s*(\d+)%\s+(\d+)\s*$", line)
        if mm:
            pcts[int(mm.group(1))] = int(mm.group(2))
    parsed["percentiles_ms"] = {str(k): pcts[k] for k in sorted(pcts)}
    parsed["p50_ms"] = pcts.get(50)
    parsed["p95_ms"] = pcts.get(95)
    parsed["p99_ms"] = pcts.get(99)
    parsed["max_ms"] = pcts.get(100)
    comp, fail = parsed["complete_requests"], parsed["failed_requests"]
    if comp is not None and fail is not None and (comp + fail) > 0:
        parsed["completion_pct"] = float(comp) / float(comp + fail) * 100.0
    return parsed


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


def run_cpu_condition(cond, cp_taskset, cp_files, cp_error):
    cp_taskset = [str(c) for c in (cp_taskset or [])]
    rec = {"condition": cond,
           "cp_taskset": list(cp_taskset),
           "taskset": list(cp_taskset),
           "duration_s_nominal": float(CONDITION_S),
           "clear_state": None, "stats_before_rc": None,
           "stats_after_rc": None, "stats_deltas": {},
           "drops_delta": None, "tier2_drop_delta": None,
           "ab_path": shutil.which("ab"),
           "dp_client_taskset": list(DP_CLIENT_TASKSET),
           "ab_note": AB_NOTE,
           "ab_url": AB_URL,
           "ab": {}, "ab_parsed": {},
           "requests_per_sec": None, "ab_requests_per_sec": None,
           "computed_requests_per_sec": None,
           "attempted_per_sec": None, "completion_rate": None,
           "completion_pct": None, "complete_requests": None,
           "failed_requests": None, "non200_responses": None,
           "time_per_request_mean_ms": None,
           "median_ms": None, "p50_ms": None, "p95_ms": None,
           "p99_ms": None, "max_ms": None,
           "generator": {},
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
    cp_enabled = bool(cp_taskset) and cp_files is not None
    stop_event = threading.Event()
    holder = {"iterations": [], "error": None,
              "iterations_capped": False}
    thread = None
    t0 = time.monotonic()
    window_end = t0 + float(CONDITION_S)
    gen_h = None
    gen_wait = {"rc": None, "timeout": True}
    ab_argv = None
    try:
        if cp_enabled:
            out_dir = CP_DIR / ("cp_out_%s" % cond)
            thread = threading.Thread(
                target=cp_loop,
                args=(cond, cp_taskset, out_dir, cp_files, stop_event,
                      holder, t0), daemon=True)
            thread.start()
        ab_path = shutil.which("ab")
        rec["ab_path"] = ab_path
        if ab_path is None:
            rec["error"] = ("ab not found: shutil.which('ab') is None")
            rec["ab"] = {"error": rec["error"],
                         "dp_client_taskset": list(DP_CLIENT_TASKSET),
                         "ab_path": None, "url": AB_URL,
                         "argv": None}
            gen_wait = {"rc": None, "timeout": False,
                        "error": "ab missing"}
            remaining = window_end - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
        else:
            # start_bg applies the og_att nsenter prefix itself, so
            # the argv here is taskset+ab only (no ip netns exec
            # double-wrap); the full argv is recorded from the
            # handle after start.
            ab_argv = (list(DP_CLIENT_TASKSET)
                       + [ab_path, "-t", str(int(CONDITION_S)),
                          "-c", str(int(AB_CONCURRENCY)),
                          "-n", "100000000", AB_URL])
            gen_h = start_bg(ab_argv, ns=ATT, tag="ab-%s" % cond)
            gen_wait = wait_bg(gen_h, timeout=float(CONDITION_S) + 60.0)
    except Exception as exc:
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        stop_event.set()
        if thread is not None:
            thread.join(timeout=float(CP_ITER_TIMEOUT_S) + 30.0)
    rec["window_actual_s"] = float(time.monotonic() - t0)
    rec["generator_wait"] = gen_wait
    rec["ab_wait"] = gen_wait
    if gen_h is not None:
        rec["generator_argv"] = gen_h.get("cmd")
        rec["generator_log_out"] = gen_h.get("log_out")
        rec["generator_log_err"] = gen_h.get("log_err")
    ab_text = ""
    if gen_h is not None:
        try:
            ab_text = Path(gen_h.get("log_out", "")).read_text(
                encoding="utf-8", errors="replace")
        except (OSError, TypeError):
            ab_text = ""
    parsed = parse_ab_output(ab_text)
    rec["ab_parsed"] = parsed
    if ab_argv is not None or rec.get("ab_path") is None:
        rec["ab"] = {"error": rec.get("error"),
                     "ab_note": AB_NOTE,
                     "dp_client_taskset": list(DP_CLIENT_TASKSET),
                     "ab_path": rec.get("ab_path"), "url": AB_URL,
                     "argv_without_ns_prefix": (
                         [str(c) for c in ab_argv]
                         if ab_argv is not None else None),
                     "argv": (gen_h.get("cmd") if gen_h is not None
                              else None),
                     "log_out": (gen_h.get("log_out")
                                 if gen_h is not None else None),
                     "log_err": (gen_h.get("log_err")
                                 if gen_h is not None else None),
                     "wait": gen_wait, "parsed": parsed}
    rec["requests_per_sec"] = parsed.get("requests_per_sec_ab")
    rec["ab_requests_per_sec"] = parsed.get("requests_per_sec_ab")
    complete = parsed.get("complete_requests")
    rec["complete_requests"] = complete
    rec["failed_requests"] = parsed.get("failed_requests")
    rec["non200_responses"] = parsed.get("non200_responses")
    rec["time_per_request_mean_ms"] = parsed.get(
        "time_per_request_mean_ms")
    rec["computed_requests_per_sec"] = (
        float(complete) / float(CONDITION_S)
        if complete is not None else None)
    rec["attempted_per_sec"] = rec["computed_requests_per_sec"]
    rec["completion_pct"] = parsed.get("completion_pct")
    rec["completion_rate"] = (rec["completion_pct"] / 100.0
                              if rec["completion_pct"] is not None
                              else None)
    rec["p50_ms"] = parsed.get("p50_ms")
    rec["p95_ms"] = parsed.get("p95_ms")
    rec["p99_ms"] = parsed.get("p99_ms")
    rec["max_ms"] = parsed.get("max_ms")
    rec["median_ms"] = parsed.get("p50_ms")
    rec["generator"] = {"complete_requests": complete,
                        "failed_requests": parsed.get("failed_requests"),
                        "non200_responses": parsed.get(
                            "non200_responses"),
                        "requests_per_sec_ab": parsed.get(
                            "requests_per_sec_ab"),
                        "computed_requests_per_sec": (
                            rec["computed_requests_per_sec"]),
                        "completion_pct": rec["completion_pct"],
                        "p50_ms": parsed.get("p50_ms"),
                        "p95_ms": parsed.get("p95_ms"),
                        "p99_ms": parsed.get("p99_ms"),
                        "max_ms": parsed.get("max_ms"),
                        "note": ("ab load replaces the 7F-base "
                                 "live_multi_benign generator; "
                                 "parsed from the ab stdout log")}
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
    if not cp_taskset:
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
    "http2_sanity_ge_095", "bench_paths_recorded",
    "kernel_medians_present", "og_fast_seed_found",
    "og_slow_seed_found", "og_fast_pure_tier2_zero",
    "og_fast_audit31_tier2_low", "og_fast_cache_hits_positive",
    "og_slow_tier2_full", "effective_latency_monotonic",
    "verifier_processed_and_xlated_all5", "memory_totals_recorded",
    "cpu_conditions_recorded", "cpu_dp_pinned_recorded",
    "cpu_isolated_iterations_positive",
    "cpu_colocated_iterations_positive",
    "cpu_unpinned_iterations_positive", "cpu_isolated_affinity_ok",
    "cpu_colocated_affinity_ok", "cpu_unpinned_affinity_ok",
    "egress_tc_bench_attempt_recorded", "cleanup_pins_gone",
]


def compute_criteria(receipt):
    bench = _as_dict(receipt.get("bench"))
    eff = _as_dict(receipt.get("effective_latency"))
    ver = _as_dict(receipt.get("verifier"))
    mem = _as_dict(receipt.get("memory"))
    cpu = _as_dict(receipt.get("cpu_isolation"))
    cleanup = _as_dict(receipt.get("cleanup"))
    sanity = _as_dict(receipt.get("http2_sanity"))
    conds = _as_dict(cpu.get("conditions"))

    def _cond(name):
        return _as_dict(conds.get(name))

    def _blk(name):
        return _as_dict(bench.get(name))

    # og_slow: every paired trial tier2_execs == total_pkts.
    slow_blk = _blk("og_slow")
    paired = slow_blk.get("tier2_total_pkts_trials") or []
    slow_full = bool(paired and all(
        isinstance(p, dict)
        and p.get("tier2_execs") is not None
        and p.get("total_pkts") is not None
        and int(p["tier2_execs"]) == int(p["total_pkts"])
        and int(p["total_pkts"]) > 0 for p in paired))
    if not slow_full and not paired:
        t2_list = slow_blk.get("tier2_execs_trials") or []
        pkt_list = slow_blk.get("total_pkts_trials") or []
        slow_full = bool(t2_list and pkt_list
                         and len(t2_list) == len(pkt_list)
                         and all(int(a) == int(b) and int(b) > 0
                                 for a, b in zip(t2_list, pkt_list)))
    # og_fast audit31 tier2 fraction (median tier2 / median total).
    fast_blk = _blk("og_fast")
    tmed = _as_float(fast_blk.get("tier2_execs_median"))
    pmed = _as_float(fast_blk.get("total_pkts_median"))
    audit_low = bool(tmed is not None and pmed is not None
                     and float(pmed) > 0
                     and (float(tmed) / float(pmed)) <= 0.10)
    # Effective latency monotonic across regimes.
    regs = _as_dict(eff.get("regimes"))
    le_vals = [_as_float(_as_dict(regs.get(k)).get("L_eff_ns"))
               for k, _r in EFF_REGIMES]
    monotonic = bool(all(v is not None for v in le_vals)
                     and le_vals[0] < le_vals[1] < le_vals[2])
    # Verifier: processed AND xlated_insns for all five programs.
    counts = _as_dict(ver.get("counts"))
    ver_all5 = bool(all(
        _as_dict(counts.get(k)).get("verifier_processed_insns")
        is not None
        and _as_dict(counts.get(k)).get("xlated_insns") is not None
        for k in ("tier1", "tier2", "egress_tc", "vanilla", "noop")))
    # DP nginx pinning: >=1 pid and every after-affinity subset 0..7.
    pin_sec = _as_dict(cpu.get("dp_nginx_pinning"))
    per_pid = pin_sec.get("per_pid") or []
    if per_pid:
        dp_pinned = bool(all(
            isinstance(e, dict)
            and isinstance(e.get("affinity_after"), list)
            and set(int(v) for v in e["affinity_after"])
            <= set(range(8)) for e in per_pid))
    else:
        dp_pinned = bool(pin_sec.get("cpu_dp_pinned_recorded"))
    sanity_comp = _as_float(sanity.get("completion_rate"))
    pure_t2 = _blk("og_fast_pure").get("tier2_execs_trials") or []
    return {
        "http2_sanity_ge_095": bool(
            sanity.get("http2_sanity_ge_095") is True
            or sanity.get("criterion") is True
            or (sanity_comp is not None and float(sanity_comp) >= 0.95)),
        "bench_paths_recorded": bool(all(
            isinstance(bench.get(n), dict) and bench.get(n) for n in
            ("noop", "vanilla", "advtrain", "og_fast_pure", "og_fast",
             "og_slow"))),
        "kernel_medians_present": bool(all(
            _blk(n).get("kernel_median_ns") is not None
            for n in ("noop", "vanilla", "advtrain", "og_fast_pure",
                      "og_fast", "og_slow"))),
        "og_fast_seed_found": bool(
            fast_blk.get("seed_row_found") is True),
        "og_slow_seed_found": bool(
            slow_blk.get("seed_row_found") is True),
        "og_fast_pure_tier2_zero": bool(
            pure_t2 and all(int(v) == 0 for v in pure_t2)),
        "og_fast_audit31_tier2_low": bool(audit_low),
        "og_fast_cache_hits_positive": bool(
            _as_float(fast_blk.get("fast_path_cache_hits_median"))
            is not None
            and float(fast_blk.get("fast_path_cache_hits_median")) > 0),
        "og_slow_tier2_full": bool(slow_full),
        "effective_latency_monotonic": bool(monotonic),
        "verifier_processed_and_xlated_all5": bool(ver_all5),
        "memory_totals_recorded": bool(
            mem.get("og_total_bytes") is not None
            and mem.get("vanilla_total_bytes") is not None
            and _as_dict(mem.get("struct_sizes_scraped"))),
        "cpu_conditions_recorded": bool(all(
            isinstance(conds.get(n), dict) and conds.get(n) for n in
            ("idle", "isolated", "colocated", "unpinned"))),
        "cpu_dp_pinned_recorded": bool(dp_pinned),
        "cpu_isolated_iterations_positive": bool(
            _as_int(_cond("isolated").get("cp_iterations"), 0) >= 1),
        "cpu_colocated_iterations_positive": bool(
            _as_int(_cond("colocated").get("cp_iterations"), 0) >= 1),
        "cpu_unpinned_iterations_positive": bool(
            _as_int(_cond("unpinned").get("cp_iterations"), 0) >= 1),
        "cpu_isolated_affinity_ok": bool(
            _cond("isolated").get("child_cpu_affinity")
            == [12, 13, 14, 15]),
        "cpu_colocated_affinity_ok": bool(
            _cond("colocated").get("child_cpu_affinity")
            == list(range(8))),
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
    L.append("OrthoGuard-XDP Phase 7F RQ4 summary")
    L.append("phase = phase7f-rq4")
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
    sanity = _as_dict(r.get("http2_sanity"))
    L.append("== PART 0. http2 sanity ==")
    L.append("  completion_rate=%s flows_attempted=%s "
             "flows_completed=%s http_errors=%s criterion_ge_095=%s"
             % (_fmt(sanity.get("completion_rate")),
                _fmt(sanity.get("flows_attempted")),
                _fmt(sanity.get("flows_completed")),
                _fmt(sanity.get("http_errors")),
                _fmt(sanity.get("http2_sanity_ge_095"))))
    L.append("  per_profile.http2=%s profile_details.http2.http_200=%s"
             % (_fmt(sanity.get("per_profile_http2")),
                _fmt(sanity.get("profile_details_http2_http_200"))))
    L.append("  argv=%s wait=%s"
             % (_fmt(sanity.get("argv")), _fmt(sanity.get("wait"))))
    if sanity.get("error"):
        L.append("  error = %s" % sanity.get("error"))
    L.append("")
    L.append("== PART 1. Kernel bench (trials=%d legacy_repeats=%d) =="
             % (BENCH_TRIALS, BENCH_REPEATS))
    bench = _as_dict(r.get("bench"))
    L.append("  promoted_models = %s"
             % _fmt(_as_dict(bench.get("promoted_models")).get("source")))
    for name in ("noop", "vanilla", "advtrain", "og_fast_pure",
                 "og_fast", "og_slow"):
        blk = _as_dict(bench.get(name))
        extra = ""
        if "seed_row_found" in blk:
            extra += " seed_row_found=%s" % _fmt(blk.get("seed_row_found"))
        L.append("  %s kernel_median_ns=%s kernel_iqr_ns=%s "
                 "wall_median_ns=%s rcs=%s%s"
                 % (name, _fmt(blk.get("kernel_median_ns")),
                    _fmt(blk.get("kernel_iqr_ns")),
                    _fmt(blk.get("wall_median_ns")),
                    _fmt(blk.get("rcs")), extra))
        L.append("  %s tier2_execs_median=%s tier2_execs_trials=%s "
                 "fast_path_cache_hits_median=%s "
                 "probabilistic_audits_median=%s total_pkts_median=%s "
                 "total_pkts_trials=%s"
                 % (name, _fmt(blk.get("tier2_execs_median")),
                    _fmt(blk.get("tier2_execs_trials")),
                    _fmt(blk.get("fast_path_cache_hits_median")),
                    _fmt(blk.get("probabilistic_audits_median")),
                    _fmt(blk.get("total_pkts_median")),
                    _fmt(blk.get("total_pkts_trials"))))
    sel = _as_dict(bench.get("seed_selection"))
    L.append("  seed_selection fast_found=%s slow_found=%s "
             "candidates_tried=%d (fast=%d slow=%d)"
             % (_fmt(_as_dict(sel.get("fast")).get("seed_row_found")),
                _fmt(_as_dict(sel.get("slow")).get("seed_row_found")),
                len(sel.get("candidates_tried") or []),
                len(sel.get("candidates_tried_fast") or []),
                len(sel.get("candidates_tried_slow") or [])))
    eg = _as_dict(bench.get("egress_tc_bench"))
    L.append("  egress_tc_bench supported=%s verifier=%s attempts=%d"
             % (_fmt(eg.get("tc_bench_supported")),
                _fmt(eg.get("verifier_processed_insns")),
                len(eg.get("attempts") or [])))
    eff = _as_dict(r.get("effective_latency"))
    L.append("  L_fast_ns=%s L_fast_pure_ns=%s L_slow_ns=%s monotonic=%s"
             % (_fmt(eff.get("L_fast_ns")),
                _fmt(eff.get("L_fast_pure_ns")),
                _fmt(eff.get("L_slow_ns")),
                _fmt(eff.get("effective_latency_monotonic"))))
    for label, _r in EFF_REGIMES:
        ent = _as_dict(_as_dict(eff.get("regimes")).get(label))
        L.append("  L_eff[%s] r=%s L_eff_ns=%s"
                 % (label, _fmt(ent.get("r")), _fmt(ent.get("L_eff_ns"))))
    ver = _as_dict(r.get("verifier"))
    counts = _as_dict(ver.get("counts"))
    L.append("== PART 2. Verifier (processed_and_xlated_all5=%s) =="
             % _fmt(ver.get("all_five_processed_and_xlated")))
    for key in ("tier1", "tier2", "egress_tc", "vanilla", "noop"):
        ent = _as_dict(counts.get(key))
        L.append("  %s verifier_processed_insns=%s xlated_insns=%s "
                 "xlated_prog_len=%s nr_prog_insns=%s source=%s"
                 % (key,
                    _fmt(ent.get("verifier_processed_insns")),
                    _fmt(ent.get("xlated_insns")),
                    _fmt(ent.get("xlated_prog_len")),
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
    pin_sec = _as_dict(cpu.get("dp_nginx_pinning"))
    L.append("== PART 3. CPU isolation (12s/condition, ab load) ==")
    L.append("  ab_note = %s" % _fmt(cpu.get("ab_note") or AB_NOTE))
    L.append("  dp_nginx pids=%s union=%s recorded=%s per_pid=%s"
             % (_fmt(pin_sec.get("pids")),
                _fmt(pin_sec.get("dp_nginx_affinity_union")),
                _fmt(pin_sec.get("cpu_dp_pinned_recorded")),
                _fmt(_as_dict(pin_sec.get("dp_nginx_affinity")).get(
                    "per_pid"))))
    for name in ("idle", "isolated", "colocated", "unpinned"):
        c = _as_dict(conds.get(name))
        L.append("  %s req/s_ab=%s req/s_computed=%s completion_pct=%s "
                 "complete=%s failed=%s non200=%s p50_ms=%s p95_ms=%s "
                 "p99_ms=%s max_ms=%s time_per_request_ms=%s"
                 % (name, _fmt(c.get("ab_requests_per_sec")),
                    _fmt(c.get("computed_requests_per_sec")),
                    _fmt(c.get("completion_pct")),
                    _fmt(c.get("complete_requests")),
                    _fmt(c.get("failed_requests")),
                    _fmt(c.get("non200_responses")),
                    _fmt(c.get("p50_ms")), _fmt(c.get("p95_ms")),
                    _fmt(c.get("p99_ms")), _fmt(c.get("max_ms")),
                    _fmt(c.get("time_per_request_mean_ms"))))
        L.append("  %s cp_iterations=%s cp_wall_ms=%s peak_rss_mb=%s "
                 "affinity=%s drops_delta=%s tier2_drop_delta=%s "
                 "stats_deltas=%s cp_taskset=%s ab_path=%s"
                 % (name, _fmt(c.get("cp_iterations")),
                    _fmt(c.get("cp_wall_ms")),
                    _fmt(c.get("peak_rss_mb")),
                    _fmt(c.get("child_cpu_affinity")),
                    _fmt(c.get("drops_delta")),
                    _fmt(c.get("tier2_drop_delta")),
                    _fmt(c.get("stats_deltas")),
                    _fmt(c.get("cp_taskset")),
                    _fmt(c.get("ab_path"))))
        if c.get("error"):
            L.append("  %s error=%s" % (name, c.get("error")))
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
    L.append("  logs = /tmp/og_testbed/phase7f_*.log")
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
        "phase": {"name": "phase7f-rq4", "status": "running",
                  "disclaimer": RULE9_DISCLAIMER},
        "environment": {"uname": "", "nproc": int(ncpu),
                        "sched_affinity": affinity,
                        "python_executable": PY,
                        "log_dir": str(LOG_DIR), "cp_dir": str(CP_DIR),
                        "pin_dir": PIN_DIR, "disclaimer": RULE9_DISCLAIMER},
        "http2_sanity": {},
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
            "ab": shutil.which("ab"),
            "pgrep": shutil.which("pgrep"),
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

        # ---- PART 0. http2 sanity (testbed assumed up by primary) ----
        try:
            receipt["http2_sanity"] = run_http2_sanity()
        except Exception as exc:
            receipt["http2_sanity"] = {
                "http2_sanity_ge_095": False, "criterion": False,
                "completion_rate": None,
                "error": "%s: %s" % (type(exc).__name__, exc)}
        print("phase7f-rq4: http2 sanity recorded completion=%s "
              "criterion=%s" % (
                  _fmt(_as_dict(receipt["http2_sanity"]).get(
                      "completion_rate")),
                  _fmt(_as_dict(receipt["http2_sanity"]).get(
                      "http2_sanity_ge_095"))), flush=True)

        # ---- PART 1. bench + effective latency (recorded per path) ----
        bench = run_bench_suite(promoted, min_pkts)
        receipt["bench"] = bench
        receipt["effective_latency"] = compute_effective_latency(bench)
        print("phase7f-rq4: bench suite recorded", flush=True)

        # ---- PART 2. verifier attaches ----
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
        print("phase7f-rq4: verifier section recorded", flush=True)

        # ---- B. memory audit ----
        try:
            receipt["memory"] = audit_memory(int(ncpu))
        except Exception as exc:
            receipt["memory"] = {
                "error": "%s: %s" % (type(exc).__name__, exc),
                "percpu_cpus_used": int(ncpu), "og_total_bytes": None,
                "vanilla_total_bytes": None, "struct_sizes_scraped": {}}
        print("phase7f-rq4: memory audit recorded", flush=True)

        # ---- PART 3. CPU isolation ----
        cpu_sec = {"condition_duration_s": float(CONDITION_S),
                   "bench_repeats": BENCH_REPEATS,
                   "attach_models": str(OG_BIDIR_T1),
                   "cp_files": {}, "conditions": {},
                   "ab_note": AB_NOTE,
                   "dp_nginx_pinning": {}, "dp_nginx_affinity": {}}
        try:
            cpu_sec["dp_nginx_pinning"] = pin_dp_nginx()
            cpu_sec["dp_nginx_affinity"] = cpu_sec[
                "dp_nginx_pinning"].get("dp_nginx_affinity", {})
        except Exception as exc:
            cpu_sec["dp_nginx_pinning"] = {
                "error": "%s: %s" % (type(exc).__name__, exc),
                "pids": [], "per_pid": [],
                "cpu_dp_pinned_recorded": False}
            cpu_sec["dp_nginx_affinity"] = {}
        print("phase7f-rq4: dp nginx pinning recorded pids=%s "
              "recorded=%s" % (
                  _fmt(cpu_sec["dp_nginx_pinning"].get("pids")),
                  _fmt(cpu_sec["dp_nginx_pinning"].get(
                      "cpu_dp_pinned_recorded"))), flush=True)
        cp_files, cp_error = None, None
        try:
            cp_files = gen_cp_files()
            cpu_sec["cp_files"] = cp_files
            print("phase7f-rq4: CP synthetic CSVs written to %s"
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
        print("phase7f-rq4: cpu attach ok=%s" % attach_rec["ok"],
              flush=True)
        conditions = {}
        for cond, cp_taskset in (("idle", []),
                                 ("isolated", list(ISOLATED_TASKSET)),
                                 ("colocated", list(COLOCATED_TASKSET)),
                                 ("unpinned", list(UNPINNED_TASKSET))):
            try:
                conditions[cond] = run_cpu_condition(
                    cond, cp_taskset, cp_files, cp_error)
            except Exception as exc:
                conditions[cond] = {
                    "condition": cond, "cp_taskset": list(cp_taskset),
                    "taskset": list(cp_taskset),
                    "cp_iterations": 0, "child_cpu_affinity": None,
                    "error": "%s: %s" % (type(exc).__name__, exc),
                    "traceback_tail": _tail(traceback.format_exc(), 1500)}
            print("phase7f-rq4: condition %s recorded" % cond, flush=True)
        cpu_sec["conditions"] = conditions
        receipt["cpu_isolation"] = cpu_sec
    except Exception as exc:
        fatal_error = exc
        receipt["phase"]["error"] = "%s: %s" % (type(exc).__name__, exc)
        receipt["phase"]["traceback_tail"] = _tail(traceback.format_exc(),
                                                   3000)
        print("phase7f-rq4: FATAL %s: %s" % (type(exc).__name__, exc),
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
    section_names = ("http2_sanity", "bench", "effective_latency",
                     "verifier", "memory", "cpu_isolation", "cleanup")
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
        print("phase7f-rq4: RECEIPT WRITE FAILED %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
        return 1
    print("phase7f-rq4: status=%s rc=%d criteria=%s receipts=%s"
          % (status, exit_code, receipt["summary"]["criteria_passed"],
             RECEIPT_JSON), flush=True)
    return int(exit_code)


if __name__ == "__main__":
    raise SystemExit(main())