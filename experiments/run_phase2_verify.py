#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 2 verify orchestrator (primary-agent run only).

Sequence: preflight -> testbed/setup_testbed.sh -> OG og-attach
(enforcement off) -> 2A loader benches (noop / vanilla / OG fast-pass /
OG slow tier2, 5 trials each) -> 2B bidirectional server-feature check
-> 2C admission/suspect survival OG vs vanilla -> 2D ringbuf bounded
emission under force-t2 flood -> 2E salt-rotation expert rehashing ->
2F concurrent slowloris saturation with benign probe. Teardown ALWAYS
runs in a finally block (best-effort og-detach first when OG is the
attached stack), then a JSON receipt and a deterministic text summary
are written under docs/receipts/.

Failure policy (documented choices):
- setup, attach/og-attach, bench-load and og-set-config failures are
  fatal (raise) because later measurements would be invalid.
- Per-test measurement anomalies (e.g. tier2 not slower than fast-pass,
  probe success below 0.30, suspect survival patterns, ringbuf bound
  violations) are recorded as receipt fields/booleans; collection
  continues and the receipt is always written.

Environment honesty (Rule 9): all traffic is live sockets through a
WSL2 veth/NetNS testbed with SKB/generic XDP attached in og_mid. Bench
kernel_duration_ns_per_pkt is the loader's own prog-test timing as
reported in its JSON (kernel vs wall figures are both recorded); no
line-rate or native-XDP claim is made from these results.

This script is executed only by the primary agent (root, WSL) in its
own session; Track B workers never run it. All subprocess calls use
list form (no shell). The loader is always run host-direct; attach
commands carry the loader's own trailing --netns og_mid (setns NEWNET
only) because `ip netns exec` would hide host bpffs pins in a private
mount namespace.
"""

import csv
import importlib.util
import json
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

# --------------------------------------------------------------------------
# Constants (primary agent may tweak durations only by editing these).
# --------------------------------------------------------------------------
VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_phase2")
REPO = Path(__file__).resolve().parents[1]
LOADER_DIR = REPO / "data_plane"
LOADER = LOADER_DIR / "og_loader"
VANILLA_OBJ = LOADER_DIR / "vanilla_xdp.bpf.o"
NOOP_OBJ = LOADER_DIR / "xdp_pass_noop.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
GENERATOR_MODULE = REPO / "control_plane" / "test_phase2_dataplane.py"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase2-dataplane-verify.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase2-dataplane-summary.txt"
C2_STATS_PATH = "/tmp/og_testbed/c2_stats.json"
MODELS_DIR = WORK / "models"
TIER1_MODEL = MODELS_DIR / "tier1_test.csv"
TIER2_MODEL = MODELS_DIR / "tier2_test.csv"
TIER1_FASTPASS_MODEL = MODELS_DIR / "tier1_fastpass.csv"
VANILLA_MODEL = MODELS_DIR / "vanilla_test.csv"

VICTIM_IP = "10.10.2.2"
SRC_NORMAL = "10.10.1.2"
SRC_3G = "10.10.1.3"
SEED = "42"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

BENCH_REPEATS = 100000
BENCH_TRIALS = 5
DUR_BENIGN_2B = 15
DUR_ESTABLISH_2C = 8
DUR_EVICTION_2C = 15
DUR_FLOOD_2D = 5
RINGBUF_DURATION_2D = 5
RINGBUF_RATE_2D = 100
RINGBUF_BURST_2D = 16
DUR_BENIGN_BURST_2E = 2
DUR_2F = 20
SALTS_2E = [11, 2222, 33333, 444444, 5555555]
HOLDER_READY_PATH = "/tmp/og_testbed/mtd_ready.json"
HOLDER_CONNS_2E = 12

OG_STATS_KEYS = [
    "rx_pkts", "bypass_pkts", "admission_syn_filtered",
    "admission_admitted", "flow_creates", "suspect_promotions",
    "suspect_hits", "unique_flows_eval", "unique_flows_flagged",
    "flow_flag_latched", "tier1_fast_pass", "tier1_fast_drop",
    "tier1_escalate_t2", "tier2_execs", "tier2_pass", "tier2_drop",
    "tail_call_failures", "ringbuf_emitted",
    "ringbuf_cooldown_suppressed", "ringbuf_rate_limited",
    "ringbuf_reserve_failed", "lan_reply_updates",
]
VANILLA_STATS_KEYS = [
    "rx_pkts", "pass_pkts", "drop_pkts", "flow_creates", "flow_evals",
    "bypass_pkts", "unique_flows_eval", "unique_flows_flagged",
    "flow_flag_latched",
]
NETNS_CMDS = ("attach", "detach", "og-attach", "og-detach")

RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with SKB/generic XDP attached in og_mid; bench "
    "kernel_duration_ns_per_pkt is the loader prog-test timing as "
    "reported in its JSON (wall figures recorded separately); no "
    "line-rate or native-XDP claim is made from these results."
)

HOLDER_CODE_TEMPLATE = r'''
import http.client
import json
import os
import signal
import sys
import threading
import time

VICTIM = "__VICTIM_IP__"
SRC = "__SRC_IP__"
READY_PATH = "__READY_PATH__"
NCONN = __HOLDER_CONNS__
STOP = threading.Event()


def _handler(signum, frame):
    STOP.set()


signal.signal(signal.SIGTERM, _handler)
signal.signal(signal.SIGINT, _handler)

conns = []
ports = []
for _i in range(NCONN):
    conn = http.client.HTTPConnection(VICTIM, 8080, timeout=5,
                                      source_address=(SRC, 0))
    conn.request("GET", "/")
    resp = conn.getresponse()
    resp.read()
    conns.append(conn)
    ports.append(conn.sock.getsockname()[1])

try:
    os.makedirs(os.path.dirname(READY_PATH), exist_ok=True)
    with open(READY_PATH, "w") as fh:
        fh.write(json.dumps({"ports": ports, "pid": os.getpid()}))
except OSError:
    pass
print(json.dumps({"ready": True, "ports": ports}), flush=True)

# Periodic refresh: idle held conns exceed the nginx keepalive
# timeout (10s) and get LRU-evicted between sparse checks, so re-GET
# every still-open conn about every 1.0s. Failures drop the conn from
# the active list. held_success reports successes in the most recent
# completed round (initial round if SIGTERM arrives before round 1).
initial_success = len(conns)
active = list(conns)
rounds = 0
last_round_success = initial_success
while not STOP.is_set():
    if STOP.wait(1.0):
        break
    round_success = 0
    still_open = []
    for conn in active:
        try:
            conn.request("GET", "/")
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                round_success += 1
            still_open.append(conn)
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
    active = still_open
    rounds += 1
    last_round_success = round_success

for conn in active:
    try:
        conn.close()
    except Exception:
        pass
print(json.dumps({"held_success": last_round_success,
                  "held_total": NCONN,
                  "rounds": rounds}), flush=True)
'''


def find_obj(explicit_names, glob_pattern):
    for name in explicit_names:
        candidate = LOADER_DIR / name
        if candidate.exists():
            return candidate
    matches = sorted(LOADER_DIR.glob(glob_pattern))
    return matches[0] if matches else None


TIER1_OBJ = find_obj(["og_tier1.bpf.o", "tier1_xdp.bpf.o",
                      "og_xdp_tier1.bpf.o"], "*tier1*.bpf.o")
TIER2_OBJ = find_obj(["og_tier2.bpf.o", "tier2_xdp.bpf.o",
                      "og_xdp_tier2.bpf.o"], "*tier2*.bpf.o")
LAN_OBJ = find_obj(["og_lan_rx.bpf.o", "lan_rx_xdp.bpf.o",
                    "og_xdp_lan_rx.bpf.o"], "*lan*.bpf.o")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def _num(value):
    return "%g" % float(value)


def _rate(numer, denom):
    try:
        n = float(numer)
        d = float(denom)
    except (TypeError, ValueError):
        return 0.0
    return (n / d) if d > 0 else 0.0


def _as_int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _num_or_none(value):
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def median_iqr(values):
    """(median, iqr) over non-null numeric values; iqr = q3 - q1 with
    inclusive quantiles; median/iqr are None when no/fewer than 2
    values are available (iqr is None for n < 2)."""
    nums = [float(v) for v in values if _num_or_none(v) is not None]
    if not nums:
        return (None, None)
    median = float(statistics.median(nums))
    if len(nums) < 2:
        return (median, None)
    q1, _q2, q3 = statistics.quantiles(nums, n=4, method="inclusive")
    return (median, float(q3 - q1))


def run(cmd, timeout=120, cwd=None):
    """Run a command capturing stdout/stderr as text; never raises on rc."""
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True, text=True, timeout=timeout, cwd=cwd,
    )


def parse_json_lastline(text):
    """Parse a JSON object: last non-empty line first, else whole text."""
    if text is None:
        raise ValueError("empty stdout")
    stripped = text.strip()
    if not stripped:
        raise ValueError("empty stdout")
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    try:
        obj = json.loads(lines[-1])
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    obj = json.loads(stripped)
    if not isinstance(obj, dict):
        raise ValueError("stdout JSON is not an object")
    return obj


def loader(*args, timeout=60):
    # Host-direct always: `ip netns exec` would put the loader in a
    # private mount ns where host bpffs pins are invisible. Only
    # attach/detach-style commands need the target netns, via the
    # loader's own trailing --netns og_mid option.
    cmd = [str(LOADER)] + [str(a) for a in args]
    if args and args[0] in NETNS_CMDS:
        cmd += ["--netns", "og_mid"]
    return run(cmd, timeout=timeout)


def og_loader(*args, timeout=60):
    """Same host-direct helper for every og_loader subcommand."""
    return loader(*args, timeout=timeout)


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
    return {key: _as_int(after.get(key, 0)) - _as_int(before.get(key, 0))
            for key in keys}


def clear_flows():
    res = og_loader("clear-flows", PIN_DIR, timeout=60)
    if res.returncode != 0:
        raise RuntimeError("og_loader clear-flows failed rc=%d: %s"
                           % (res.returncode, (res.stderr or "")[-2000:]))


SET_CONFIG_FLAGS = [
    ("enforce", "--enforce"), ("bidir", "--bidir"), ("bank", "--bank"),
    ("salt", "--salt"), ("ringbuf", "--ringbuf"), ("rate", "--rate"),
    ("burst", "--burst"), ("cooldown_ms", "--cooldown-ms"),
    ("force_t2", "--force-t2"), ("admission", "--admission"),
    ("sticky_weight_x10", "--sticky-weight-x10"),
    ("tier2_threshold", "--tier2-threshold"),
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


def _bpffs_fstype():
    try:
        res = run(["findmnt", "-n", "-o", "FSTYPE", "/sys/fs/bpf"],
                  timeout=30)
    except Exception:
        return ""
    text = (res.stdout or "").strip()
    return text.splitlines()[0].strip() if text else ""


def ensure_bpffs_host():
    """Ensure bpffs is mounted in the HOST mount namespace (best-effort
    mount; caller verifies fstype == "bpf")."""
    if _bpffs_fstype() != "bpf":
        try:
            run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], timeout=30)
        except Exception:
            pass
    fstype = _bpffs_fstype()
    return {"mounted": fstype == "bpf", "fstype": fstype}


def read_c2_stats():
    try:
        with open(C2_STATS_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {"total": 0, "valid": 0, "invalid": 0,
            "first_ts": None, "last_ts": None, "received_seqs": []}


def c2_delta(before, after):
    return (_as_int(after.get("valid", 0)) - _as_int(before.get("valid", 0)),
            _as_int(after.get("total", 0)) - _as_int(before.get("total", 0)))


def read_dump_rows(csv_path):
    path = Path(csv_path)
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def dump_csv_counts(csv_path):
    rows = read_dump_rows(csv_path)
    verdict1 = 0
    by_port = {}
    for row in rows:
        verdict = _as_int(row.get("verdict", 0))
        if verdict == 1:
            verdict1 += 1
        port_key = str(_as_int(row.get("dst_port", 0)))
        bucket = by_port.setdefault(port_key, {"total": 0, "verdict1": 0})
        bucket["total"] += 1
        if verdict == 1:
            bucket["verdict1"] += 1
    return {"total": len(rows), "verdict1": verdict1,
            "by_dst_port": by_port, "rows": rows}


def og_dump(table, out_path):
    return og_loader("og-dump-flows", PIN_DIR, "--table", table,
                     str(out_path), timeout=60)


def vanilla_dump(out_path):
    return loader("dump-flows", PIN_DIR, str(out_path), timeout=60)


def _ports_in_rows(rows, dst_port, src_ip=None):
    ports = set()
    for row in rows:
        if _as_int(row.get("dst_port", -1)) != int(dst_port):
            continue
        if src_ip is not None and str(row.get("src_ip", "")).strip() != src_ip:
            continue
        ports.add(_as_int(row.get("src_port", 0)))
    return ports


def _srv_stats(rows):
    srv_gt0 = 0
    srv_max = 0
    asym_gt0 = 0
    for row in rows:
        srv = _as_int(row.get("srv_pkts", 0))
        if srv > 0:
            srv_gt0 += 1
        srv_max = max(srv_max, srv)
        if _as_int(row.get("asym_ratio_x100", 0)) > 0:
            asym_gt0 += 1
    return {"flows_total": len(rows), "srv_pkts_gt0_count": srv_gt0,
            "srv_pkts_max": srv_max, "asym_gt0_count": asym_gt0}


# --------------------------------------------------------------------------
# Agent argument builders (single source of truth for flag spelling)
# --------------------------------------------------------------------------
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


def http_flood_args(mode, duration, workers=8):
    return ["--mode", mode, "--duration", _num(duration),
            "--workers", str(int(workers)), "--target", VICTIM_IP,
            "--port", "8080", "--source-ip", SRC_NORMAL, "--seed", SEED]


def eviction_args(duration=DUR_EVICTION_2C, workers=8):
    return ["--duration", _num(duration), "--workers", str(int(workers)),
            "--target", VICTIM_IP, "--ports", "8080,8443,9443",
            "--source-ip", SRC_NORMAL, "--seed", SEED]


def agent_in_att(script, args):
    return ["ip", "netns", "exec", "og_att", VENV_PY,
            str(REPO / script)] + [str(a) for a in args]


def session_agents(specs, duration):
    """Launch all (stem, script, args) agents concurrently in og_att;
    collect last-line JSON per agent (timeout = duration + 60, then
    terminate/kill). Returns {agents, agent_rc, stderr_tail}."""
    procs = []
    for stem, script, script_args in specs:
        proc = subprocess.Popen(
            agent_in_att(script, script_args),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append((stem, proc))
    agents = {}
    agent_rc = {}
    stderr_tail = {}
    wait_timeout = float(duration) + 60.0
    for stem, proc in procs:
        try:
            stdout_text, stderr_text = proc.communicate(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                stdout_text, stderr_text = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    stdout_text, stderr_text = proc.communicate(timeout=10)
                except Exception:
                    stdout_text, stderr_text = "", "timeout-expired; killed"
        agent_rc[stem] = proc.returncode
        stderr_tail[stem] = (stderr_text or "")[-2000:]
        try:
            agents[stem] = parse_json_lastline(stdout_text)
        except ValueError as exc:
            agents[stem] = {"_parse_error": str(exc),
                            "_stdout_tail": (stdout_text or "")[-2000:]}
    return {"agents": agents, "agent_rc": agent_rc,
            "stderr_tail": stderr_tail}


def run_single_agent(script, args, duration):
    stem = Path(script).stem
    result = session_agents([(stem, script, args)], duration)
    return {
        "agent": result["agents"].get(stem, {}),
        "agent_rc": result["agent_rc"].get(stem),
        "stderr_tail": result["stderr_tail"].get(stem, ""),
    }


# --------------------------------------------------------------------------
# Attach helpers
# --------------------------------------------------------------------------
def og_attach(enforce=0, bidir=1, ringbuf=0, force_t2=0):
    res = og_loader(
        "og-attach", WAN_IF, LAN_IF, str(TIER1_OBJ), str(TIER2_OBJ),
        str(LAN_OBJ), PIN_DIR,
        "--enforce", str(int(enforce)), "--bidir", str(int(bidir)),
        "--ringbuf", str(int(ringbuf)), "--force-t2", str(int(force_t2)),
        "--tier1-model", str(TIER1_MODEL),
        "--tier2-model", str(TIER2_MODEL),
        timeout=120)
    return res


def og_detach():
    return og_loader("og-detach", WAN_IF, LAN_IF, PIN_DIR, timeout=60)


def vanilla_attach():
    # --victim-ip/--min-pkts explicit (Phase 1 orchestrator pattern):
    # without --victim-ip the loader defaults victim_ip_be=0 and every
    # packet bypasses (flow_creates=0, nothing tracked).
    return loader("attach", WAN_IF, str(VANILLA_OBJ), PIN_DIR,
                  "--enforce", "0", "--model", str(VANILLA_MODEL),
                  "--victim-ip", VICTIM_IP, "--min-pkts", "4",
                  timeout=120)


def vanilla_detach():
    return loader("detach", WAN_IF, PIN_DIR, timeout=60)


def restart_testbed(receipt, label):
    """Recreate the testbed fresh (teardown -> bpffs ensure -> setup).

    Long-lived netns state (ephemeral ports/TIME_WAIT, listen backlog)
    accumulates across segments and makes later connects fail en masse
    even though the same agents succeed on a fresh testbed. Restarting
    between major segments resets that state. Appends one entry to
    receipt["restarts"] (including on setup failure, before raising).
    """
    entry = {"label": label}
    receipt.setdefault("restarts", []).append(entry)
    teardown_res = run(["bash", str(TEARDOWN_SCRIPT)], timeout=180)
    entry["teardown_rc"] = teardown_res.returncode
    entry["teardown_stdout_tail"] = (teardown_res.stdout or "")[-3000:]
    entry["teardown_stderr_tail"] = (teardown_res.stderr or "")[-2000:]
    entry["bpffs"] = ensure_bpffs_host()
    setup_res = run(["bash", str(SETUP_SCRIPT)], timeout=180)
    entry["setup_rc"] = setup_res.returncode
    entry["setup_log_tail"] = (setup_res.stdout or "")[-3000:]
    entry["setup_stderr_tail"] = (setup_res.stderr or "")[-2000:]
    if setup_res.returncode != 0:
        raise RuntimeError(
            "setup_testbed.sh failed rc=%d (restart %s): %s"
            % (setup_res.returncode, label,
               (setup_res.stderr or "")[-2000:]))
    return entry


# --------------------------------------------------------------------------
# Teardown verification (Phase 1 patterns)
# --------------------------------------------------------------------------
def count_cmd_lines(cmd):
    try:
        res = run(cmd, timeout=30)
    except Exception:
        return 0
    return len([ln for ln in (res.stdout or "").splitlines() if ln.strip()])


def read_recorded_testbed_pids():
    pids = []
    try:
        pid_paths = sorted(Path("/tmp/og_testbed").glob("*.pid"))
    except OSError:
        return pids
    for pid_path in pid_paths:
        try:
            text = pid_path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if text.isdigit():
            pid = int(text)
            if pid not in pids:
                pids.append(pid)
    return pids


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def list_og_netns():
    names = []
    try:
        res = run(["ip", "netns", "list"], timeout=30)
    except Exception:
        return names
    for line in (res.stdout or "").splitlines():
        parts = line.split()
        if parts and "og_" in parts[0]:
            names.append(parts[0])
    return names


def host_testbed_port_listeners():
    listeners = []
    try:
        res = run(["ss", "-ltn"], timeout=30)
    except Exception:
        return listeners
    pattern = re.compile(r":(8080|8443|9443)\b")
    for line in (res.stdout or "").splitlines():
        if pattern.search(line):
            listeners.append(line.strip())
    return listeners


def run_teardown_and_verify(recorded_pids=None):
    if recorded_pids is None:
        recorded_pids = read_recorded_testbed_pids()
    verification = {}
    try:
        res = subprocess.run(["bash", str(TEARDOWN_SCRIPT)],
                             capture_output=True, text=True, timeout=180)
        verification["teardown_rc"] = res.returncode
        verification["teardown_stdout_tail"] = (res.stdout or "")[-3000:]
        verification["teardown_stderr_tail"] = (res.stderr or "")[-2000:]
    except Exception as exc:
        verification["teardown_rc"] = None
        verification["teardown_error"] = "%s: %s" % (type(exc).__name__, exc)
    verification["recorded_testbed_pids"] = list(recorded_pids)
    verification["recorded_testbed_pids_alive"] = [
        pid for pid in recorded_pids if pid_alive(pid)]
    verification["og_netns_remaining"] = list_og_netns()
    verification["bpffs_exists"] = Path(PIN_DIR).exists()
    verification["c2_procs"] = count_cmd_lines(
        ["pgrep", "-af", "tls_c2_server"])
    verification["host_testbed_port_listeners"] = (
        host_testbed_port_listeners())
    return verification


# --------------------------------------------------------------------------
# Summary text (deterministic; every number formatted from the receipt)
# --------------------------------------------------------------------------
def _fmt_value(value):
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return "%.4f" % value
    if value is None:
        return "None"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _append_flat(lines, prefix, obj):
    for key in sorted(_as_dict(obj).keys()):
        if key.startswith("_"):
            continue
        lines.append("  %s.%s = %s" % (prefix, key,
                                       _fmt_value(_as_dict(obj).get(key))))


def build_summary(receipt):
    lines = []
    lines.append("OrthoGuard-XDP Phase 2 verify summary")
    lines.append("phase = %s" % receipt.get("phase"))
    lines.append("status = %s" % receipt.get("status"))
    if receipt.get("error"):
        lines.append("error = %s" % receipt.get("error"))

    env = _as_dict(receipt.get("environment"))
    lines.append("")
    lines.append("== Environment ==")
    lines.append("  uname = %s" % env.get("uname"))
    lines.append("  python_executable = %s" % env.get("python_executable"))
    lines.append("  python_version = %s" % env.get("python_version"))
    lines.append("  %s" % env.get("disclaimer", RULE9_DISCLAIMER))

    lines.append("")
    lines.append("== OG attach ==")
    _append_flat(lines, "attach_og", receipt.get("attach_og"))
    lines.append("  attach_og_rc = %s" % _fmt_value(receipt.get("attach_og_rc")))
    lines.append("  attach_vanilla_rc = %s"
                 % _fmt_value(receipt.get("attach_vanilla_rc")))
    for restart in receipt.get("restarts", []) or []:
        restart = _as_dict(restart)
        lines.append("  restart label=%s teardown_rc=%s setup_rc=%s"
                     % (_fmt_value(restart.get("label")),
                        _fmt_value(restart.get("teardown_rc")),
                        _fmt_value(restart.get("setup_rc"))))

    lines.append("")
    lines.append("== 2A loader benches (median/IQR over 5 trials) ==")
    test2a = _as_dict(receipt.get("test2a"))
    lines.append("  tier2_gt_tier1 = %s"
                 % _fmt_value(test2a.get("tier2_gt_tier1")))
    for name in ("noop", "vanilla", "og_fast", "og_slow"):
        cfg = _as_dict(_as_dict(test2a.get("configs")).get(name))
        lines.append(
            "  [%s] kernel_median_ns=%s kernel_iqr_ns=%s wall_median_ns=%s "
            "wall_iqr_ns=%s tier1_fast_pass_median=%s tier2_execs_median=%s"
            % (name, _fmt_value(cfg.get("kernel_median_ns")),
               _fmt_value(cfg.get("kernel_iqr_ns")),
               _fmt_value(cfg.get("wall_median_ns")),
               _fmt_value(cfg.get("wall_iqr_ns")),
               _fmt_value(cfg.get("tier1_fast_pass_median")),
               _fmt_value(cfg.get("tier2_execs_median"))))
        lines.append("    kernel_trials_ns = %s"
                     % _fmt_value(cfg.get("kernel_trials_ns", [])))
        lines.append("    wall_trials_ns = %s"
                     % _fmt_value(cfg.get("wall_trials_ns", [])))
        lines.append("    rcs = %s" % _fmt_value(cfg.get("rcs", [])))
    lines.append("  verifier = %s" % _fmt_value(test2a.get("verifier")))

    lines.append("")
    lines.append("== 2B bidirectional server features ==")
    test2b = _as_dict(receipt.get("test2b"))
    for label in ("bidir1", "bidir0"):
        entry = _as_dict(test2b.get(label))
        lines.append(
            "  [%s] flows_total=%s srv_pkts_gt0_count=%s srv_pkts_max=%s "
            "asym_gt0_count=%s lan_reply_updates=%s"
            % (label, _fmt_value(entry.get("flows_total", 0)),
               _fmt_value(entry.get("srv_pkts_gt0_count", 0)),
               _fmt_value(entry.get("srv_pkts_max", 0)),
               _fmt_value(entry.get("asym_gt0_count", 0)),
               _fmt_value(entry.get("lan_reply_updates"))))
    lines.append("  bidir0_srv_zero = %s"
                 % _fmt_value(test2b.get("bidir0_srv_zero")))
    lines.append("  bidir0_asym_zero = %s"
                 % _fmt_value(test2b.get("bidir0_asym_zero")))

    lines.append("")
    lines.append("== 2C admission suspect survival (OG vs vanilla) ==")
    test2c = _as_dict(receipt.get("test2c"))
    for label in ("og", "vanilla"):
        entry = _as_dict(test2c.get(label))
        lines.append(
            "  [%s] tracked_count=%s tracked_from=%s survived_count=%s "
            "suspect_survival_rate=%s admission_syn_filtered_delta=%s "
            "flow_creates_delta=%s"
            % (label, _fmt_value(entry.get("tracked_count", 0)),
               _fmt_value(entry.get("tracked_from")),
               _fmt_value(entry.get("survived_count", 0)),
               _fmt_value(entry.get("suspect_survival_rate", 0.0)),
               _fmt_value(entry.get("admission_syn_filtered_delta")),
               _fmt_value(entry.get("flow_creates_delta", 0))))
        _append_flat(lines, "test2c.%s.eviction" % label,
                     entry.get("eviction"))
        _append_flat(lines, "test2c.%s.establishment" % label,
                     entry.get("establishment"))

    lines.append("")
    lines.append("== 2D ringbuf bounded emission (force-t2 flood) ==")
    test2d = _as_dict(receipt.get("test2d"))
    lines.append("  ringbuf_emitted = %s"
                 % _fmt_value(test2d.get("ringbuf_emitted", 0)))
    lines.append("  ringbuf_rate_limited = %s"
                 % _fmt_value(test2d.get("ringbuf_rate_limited", 0)))
    lines.append("  ringbuf_cooldown_suppressed = %s"
                 % _fmt_value(test2d.get("ringbuf_cooldown_suppressed", 0)))
    lines.append("  ringbuf_reserve_failed = %s"
                 % _fmt_value(test2d.get("ringbuf_reserve_failed", 0)))
    lines.append("  emitted_jsonl_count = %s"
                 % _fmt_value(test2d.get("emitted_jsonl_count", 0)))
    lines.append("  bound = %s" % _fmt_value(test2d.get("bound")))
    lines.append("  emitted_within_bound = %s"
                 % _fmt_value(test2d.get("emitted_within_bound")))
    lines.append("  suppressed_gt_emitted_x10 = %s"
                 % _fmt_value(test2d.get("suppressed_gt_emitted_x10")))
    lines.append("  suppressed_ratio = %s"
                 % _fmt_value(test2d.get("suppressed_ratio")))
    _append_flat(lines, "test2d.flood", test2d.get("flood"))
    _append_flat(lines, "test2d.consumer", test2d.get("consumer"))

    lines.append("")
    lines.append("== 2E salt rotation expert rehashing ==")
    test2e = _as_dict(receipt.get("test2e"))
    lines.append("  tracked_count = %s"
                 % _fmt_value(test2e.get("tracked_count", 0)))
    lines.append("  expert_changed_count = %s"
                 % _fmt_value(test2e.get("expert_changed_count", 0)))
    lines.append("  holder_success = %s"
                 % _fmt_value(test2e.get("holder_success")))
    lines.append("  holder_total = %s"
                 % _fmt_value(test2e.get("holder_total")))
    lines.append("  new_flow_expert_union = %s"
                 % _fmt_value(test2e.get("new_flow_expert_union", [])))
    lines.append("  salts = %s" % _fmt_value(test2e.get("salts", [])))
    if test2e.get("error"):
        lines.append("  error = %s" % test2e.get("error"))
    for epoch in test2e.get("per_epoch_distributions", []) or []:
        epoch = _as_dict(epoch)
        lines.append("  epoch salt=%s new_flow_count=%s distribution=%s"
                     % (_fmt_value(epoch.get("salt")),
                        _fmt_value(epoch.get("new_flow_count", 0)),
                        _fmt_value(epoch.get("expert_distribution", {}))))

    lines.append("")
    lines.append("== 2F slowloris saturation with benign probe ==")
    test2f = _as_dict(receipt.get("test2f"))
    lines.append("  probe_success_rate = %s"
                 % _fmt_value(test2f.get("probe_success_rate", 0.0)))
    lines.append("  below_030 = %s" % _fmt_value(test2f.get("below_030")))
    _append_flat(lines, "test2f.agent", test2f.get("agent"))
    _append_flat(lines, "test2f.probe", test2f.get("probe"))

    lines.append("")
    lines.append("== Teardown verification ==")
    teardown = _as_dict(receipt.get("teardown_verification"))
    for key in ("recorded_testbed_pids", "recorded_testbed_pids_alive",
                "og_netns_remaining", "bpffs_exists", "c2_procs",
                "host_testbed_port_listeners"):
        lines.append("  %s = %s" % (key, _fmt_value(teardown.get(key))))

    lines.append("")
    lines.append("== Definitions ==")
    lines.append("  Bench median/IQR: statistics.median and inclusive")
    lines.append("    quartiles (q3-q1) over the non-null per-trial values;")
    lines.append("    iqr is None for n < 2; null trials are recorded as-is.")
    lines.append("  tier2_gt_tier1 = kernel median(og_slow) > kernel")
    lines.append("    median(og_fast) (False when either median is None).")
    lines.append("  Suspect survival = tracked establishment src_ports")
    lines.append("    (dst 8080, src 10.10.1.2) still present in the suspect")
    lines.append("    dump after LRU eviction; rate = survived / tracked.")
    lines.append("  2D bound = burst + rate * duration + burst")
    lines.append("    (16 + 100*5 + 16 = 532); emitted_within_bound =")
    lines.append("    ringbuf_emitted <= bound.")
    lines.append("  2E tracked expert map: flow dump at T0; final map")
    lines.append("    merges flow+suspect dumps preferring suspect (live")
    lines.append("    state) when a port appears in both.")
    lines.append("  %s" % RULE9_DISCLAIMER)
    return "\n".join(lines) + "\n"


def write_receipts(receipt):
    RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(RECEIPT_JSON, "w", encoding="utf-8") as fh:
        json.dump(receipt, fh, indent=2, sort_keys=True)
        fh.write("\n")
    summary = build_summary(receipt)
    with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(summary)


# --------------------------------------------------------------------------
# Main flow
# --------------------------------------------------------------------------
def _load_generator_module():
    spec = importlib.util.spec_from_file_location(
        "og_test_phase2_dataplane", str(GENERATOR_MODULE))
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load generator module spec: %s"
                           % GENERATOR_MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _bench_config(name, cmd, wall_keys):
    trials = []
    rcs = []
    kernel_trials = []
    wall_trials = []
    counters = {key: [] for key in (
        "tier1_fast_pass", "tier2_execs", "tier1_escalate_t2",
        "tail_call_failures")}
    for _trial in range(BENCH_TRIALS):
        res = run(cmd, timeout=600)
        rcs.append(res.returncode)
        try:
            parsed = parse_json_lastline(res.stdout)
        except ValueError as exc:
            parsed = {"_parse_error": str(exc),
                      "_stdout_tail": (res.stdout or "")[-2000:]}
        parsed["_rc"] = res.returncode
        parsed["_stderr_tail"] = (res.stderr or "")[-2000:]
        trials.append(parsed)
        kernel_trials.append(_num_or_none(
            parsed.get("kernel_duration_ns_per_pkt")))
        wall_value = None
        for key in wall_keys:
            if parsed.get(key) is not None:
                wall_value = _num_or_none(parsed.get(key))
                break
        wall_trials.append(wall_value)
        for key in counters:
            counters[key].append(_num_or_none(parsed.get(key)))
    kernel_median, kernel_iqr = median_iqr(kernel_trials)
    wall_median, wall_iqr = median_iqr(wall_trials)
    fast_median, _fast_iqr = median_iqr(counters["tier1_fast_pass"])
    execs_median, _execs_iqr = median_iqr(counters["tier2_execs"])
    entry = {
        "cmd": [str(c) for c in cmd],
        "trials": trials,
        "rcs": rcs,
        "kernel_trials_ns": kernel_trials,
        "wall_trials_ns": wall_trials,
        "kernel_median_ns": kernel_median,
        "kernel_iqr_ns": kernel_iqr,
        "wall_median_ns": wall_median,
        "wall_iqr_ns": wall_iqr,
        "tier1_fast_pass_trials": counters["tier1_fast_pass"],
        "tier2_execs_trials": counters["tier2_execs"],
        "tier1_escalate_t2_trials": counters["tier1_escalate_t2"],
        "tail_call_failures_trials": counters["tail_call_failures"],
        "tier1_fast_pass_median": fast_median,
        "tier2_execs_median": execs_median,
    }
    return entry


def main():
    try:
        uname_res = run(["uname", "-a"], timeout=15)
        uname_text = (uname_res.stdout or "").strip()
    except Exception:
        uname_text = ""
    receipt = {
        "phase": "phase2-dataplane-verify",
        "environment": {
            "uname": uname_text,
            "python_executable": sys.executable,
            "python_version": sys.version.splitlines()[0] if sys.version else "",
            "disclaimer": RULE9_DISCLAIMER,
        },
        "bpffs": {},
        "attach_og": {},
        "attach_og_rc": None,
        "attach_og_stderr_tail": "",
        "attach_vanilla_rc": None,
        "restarts": [],
        "test2a": {},
        "test2b": {},
        "test2c": {},
        "test2d": {},
        "test2e": {},
        "test2f": {},
        "teardown_verification": {},
        "status": "failed",
    }
    state = {"og": False, "vanilla": False}
    error = None
    try:
        # 0) Preflight, work dir, model generation, bpffs, setup.
        WORK.mkdir(parents=True, exist_ok=True)
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        required = [
            LOADER, VANILLA_OBJ, NOOP_OBJ, SETUP_SCRIPT, TEARDOWN_SCRIPT,
            GENERATOR_MODULE,
            REPO / "attack_engine" / "benign_traffic.py",
            REPO / "attack_engine" / "attack_slowloris.py",
            REPO / "attack_engine" / "attack_http_flood.py",
            REPO / "attack_engine" / "attack_lru_eviction.py",
        ]
        missing = [str(p) for p in required if not p.exists()]
        for label, obj in (("tier1_obj", TIER1_OBJ), ("tier2_obj", TIER2_OBJ),
                           ("lan_obj", LAN_OBJ)):
            if obj is None:
                missing.append("%s (no matching *.bpf.o in %s)"
                               % (label, LOADER_DIR))
        if missing:
            raise FileNotFoundError(
                "preflight missing required files: %s" % ", ".join(missing))

        gen = _load_generator_module()
        gen.write_tier1_model(TIER1_MODEL, variant="test")
        gen.write_tier2_models(TIER2_MODEL)
        gen.write_tier1_fastpass_model(TIER1_FASTPASS_MODEL)
        gen.write_vanilla_model(VANILLA_MODEL)
        receipt["models"] = {
            "tier1": str(TIER1_MODEL), "tier2": str(TIER2_MODEL),
            "tier1_fastpass": str(TIER1_FASTPASS_MODEL),
            "vanilla": str(VANILLA_MODEL),
        }

        receipt["bpffs"] = ensure_bpffs_host()
        setup_res = run(["bash", str(SETUP_SCRIPT)], timeout=180)
        receipt["setup_log_tail"] = (setup_res.stdout or "")[-3000:]
        receipt["setup_stderr_tail"] = (setup_res.stderr or "")[-2000:]
        if setup_res.returncode != 0:
            raise RuntimeError("setup_testbed.sh failed rc=%d: %s"
                               % (setup_res.returncode,
                                  (setup_res.stderr or "")[-2000:]))
        receipt["bpffs"] = ensure_bpffs_host()
        if not receipt["bpffs"].get("mounted"):
            raise RuntimeError(
                "bpffs not mounted on /sys/fs/bpf after host-side ensure "
                "(fstype=%r)" % (receipt["bpffs"].get("fstype", ""),))

        # 1) OG attach (enforce0, bidir1, ringbuf0, force0; test models
        # loaded into bank0 via og-attach model flags).
        attach_res = og_attach(enforce=0, bidir=1, ringbuf=0, force_t2=0)
        receipt["attach_og_rc"] = attach_res.returncode
        receipt["attach_og_stderr_tail"] = (attach_res.stderr or "")[-2000:]
        try:
            receipt["attach_og"] = parse_json_lastline(attach_res.stdout)
        except ValueError as exc:
            receipt["attach_og"] = {"_parse_error": str(exc),
                                    "_stdout_tail": (attach_res.stdout or "")[-2000:]}
        if attach_res.returncode != 0:
            raise RuntimeError("og-attach failed rc=%d: %s"
                               % (attach_res.returncode,
                                  (attach_res.stderr or "")[-2000:]))
        state["og"] = True

        # 2A) Benches (host-direct; 5 trials each, repeats 100000).
        test2a = {"configs": {}, "tier2_gt_tier1": False}
        receipt["test2a"] = test2a
        bench_specs = [
            ("noop", [str(LOADER), "bench", str(NOOP_OBJ),
                      "--repeats", str(BENCH_REPEATS)],
             ["duration_ns_per_pkt", "wall_ns_per_pkt"]),
            ("vanilla", [str(LOADER), "bench", str(VANILLA_OBJ),
                         "--model", str(VANILLA_MODEL),
                         "--repeats", str(BENCH_REPEATS)],
             ["duration_ns_per_pkt", "wall_ns_per_pkt"]),
            ("og_fast", [str(LOADER), "og-bench", str(TIER1_OBJ),
                         str(TIER2_OBJ),
                         "--tier1-model", str(TIER1_FASTPASS_MODEL),
                         "--tier2-model", str(TIER2_MODEL),
                         "--mode", "fast_pass",
                         "--repeats", str(BENCH_REPEATS)],
             ["wall_ns_per_pkt", "duration_ns_per_pkt"]),
            ("og_slow", [str(LOADER), "og-bench", str(TIER1_OBJ),
                         str(TIER2_OBJ),
                         "--tier1-model", str(TIER1_MODEL),
                         "--tier2-model", str(TIER2_MODEL),
                         "--mode", "slow_tier2",
                         "--repeats", str(BENCH_REPEATS)],
             ["wall_ns_per_pkt", "duration_ns_per_pkt"]),
        ]
        for bench_name, bench_cmd, wall_keys in bench_specs:
            bench_entry = _bench_config(bench_name, bench_cmd, wall_keys)
            test2a["configs"][bench_name] = bench_entry
            if any(rc != 0 for rc in bench_entry["rcs"]):
                raise RuntimeError("og bench %s failed rcs=%s"
                                   % (bench_name, bench_entry["rcs"]))
        og_slow_kernel = _as_dict(
            test2a["configs"].get("og_slow")).get("kernel_median_ns")
        og_fast_kernel = _as_dict(
            test2a["configs"].get("og_fast")).get("kernel_median_ns")
        test2a["tier2_gt_tier1"] = bool(
            og_slow_kernel is not None and og_fast_kernel is not None
            and float(og_slow_kernel) > float(og_fast_kernel))
        attach_og = _as_dict(receipt.get("attach_og"))
        test2a["verifier"] = {
            "tier1": attach_og.get("tier1"),
            "tier2": attach_og.get("tier2"),
            "lan_rx": attach_og.get("lan_rx"),
        }

        # 2B) Bidir server features: bidir1 (from attach) then bidir0.
        test2b = {}
        receipt["test2b"] = test2b
        clear_flows()
        benign1 = run_single_agent(
            "attack_engine/benign_traffic.py",
            benign_args(DUR_BENIGN_2B, 2, SRC_NORMAL), DUR_BENIGN_2B)
        dump1_path = WORK / "2b_bidir1_flow.csv"
        dump1_res = og_dump("flow", dump1_path)
        stats_b1 = og_stats()
        bidir1 = _srv_stats(read_dump_rows(dump1_path))
        bidir1["dump_csv"] = str(dump1_path)
        bidir1["dump_rc"] = dump1_res.returncode
        bidir1["dump_stderr_tail"] = (dump1_res.stderr or "")[-2000:]
        bidir1["lan_reply_updates"] = stats_b1.get("lan_reply_updates")
        bidir1["agent"] = benign1["agent"]
        bidir1["agent_rc"] = benign1["agent_rc"]
        test2b["bidir1"] = bidir1

        og_set_config(bidir=0)
        clear_flows()
        benign0 = run_single_agent(
            "attack_engine/benign_traffic.py",
            benign_args(DUR_BENIGN_2B, 2, SRC_NORMAL), DUR_BENIGN_2B)
        dump0_path = WORK / "2b_bidir0_flow.csv"
        dump0_res = og_dump("flow", dump0_path)
        stats_b0 = og_stats()
        bidir0 = _srv_stats(read_dump_rows(dump0_path))
        bidir0["dump_csv"] = str(dump0_path)
        bidir0["dump_rc"] = dump0_res.returncode
        bidir0["dump_stderr_tail"] = (dump0_res.stderr or "")[-2000:]
        bidir0["lan_reply_updates"] = stats_b0.get("lan_reply_updates")
        bidir0["agent"] = benign0["agent"]
        bidir0["agent_rc"] = benign0["agent_rc"]
        test2b["bidir0"] = bidir0
        test2b["bidir0_srv_zero"] = bidir0["srv_pkts_gt0_count"] == 0
        test2b["bidir0_asym_zero"] = bidir0["asym_gt0_count"] == 0
        # bidir stays 0 for the remaining tests (features 12-17 zero),
        # except where a later step sets config explicitly.

        # 2C) Admission/suspect survival.
        test2c = {}
        receipt["test2c"] = test2c

        og_set_config(admission=2, enforce=0, bidir=0, force_t2=0)
        clear_flows()
        establish_og = run_single_agent(
            "attack_engine/attack_slowloris.py",
            slowloris_args("evasive", DUR_ESTABLISH_2C, conns=20),
            DUR_ESTABLISH_2C)
        suspect_est_path = WORK / "2c_establish_suspect.csv"
        flow_est_path = WORK / "2c_establish_flow.csv"
        og_dump("suspect", suspect_est_path)
        og_dump("flow", flow_est_path)
        suspect_ports = _ports_in_rows(
            read_dump_rows(suspect_est_path), 8080, SRC_NORMAL)
        if len(suspect_ports) >= 15:
            tracked_og = suspect_ports
            tracked_from_og = "suspect"
        else:
            tracked_og = suspect_ports | _ports_in_rows(
                read_dump_rows(flow_est_path), 8080, SRC_NORMAL)
            tracked_from_og = "union"
        stats_pre_evict_og = og_stats()
        eviction_og = run_single_agent(
            "attack_engine/attack_lru_eviction.py",
            eviction_args(DUR_EVICTION_2C, workers=8), DUR_EVICTION_2C)
        stats_post_evict_og = og_stats()
        suspect_after_path = WORK / "2c_after_eviction_suspect.csv"
        og_dump("suspect", suspect_after_path)
        survived_og = tracked_og & _ports_in_rows(
            read_dump_rows(suspect_after_path), 8080, SRC_NORMAL)
        evict_delta_og = stats_delta(stats_pre_evict_og,
                                     stats_post_evict_og, OG_STATS_KEYS)
        test2c["og"] = {
            "tracked_count": len(tracked_og),
            "tracked_from": tracked_from_og,
            "survived_count": len(survived_og),
            "suspect_survival_rate": _rate(len(survived_og),
                                           len(tracked_og)),
            "admission_syn_filtered_delta": evict_delta_og.get(
                "admission_syn_filtered", 0),
            "flow_creates_delta": evict_delta_og.get("flow_creates", 0),
            "stats_delta_eviction": evict_delta_og,
            "establishment": establish_og["agent"],
            "establishment_rc": establish_og["agent_rc"],
            "eviction": eviction_og["agent"],
            "eviction_rc": eviction_og["agent_rc"],
            "eviction_stderr_tail": eviction_og["stderr_tail"],
        }

        detach_og_res = og_detach()
        if detach_og_res.returncode != 0:
            raise RuntimeError("og-detach (2C vanilla swap) failed rc=%d: %s"
                               % (detach_og_res.returncode,
                                  (detach_og_res.stderr or "")[-2000:]))
        state["og"] = False

        # Fresh testbed for the vanilla run: the long-lived netns has
        # accumulated ephemeral-port/TIME_WAIT + backlog exhaustion
        # from the OG segment (connects fail en masse on stale state).
        restart_testbed(receipt, label="2c_vanilla")

        vanilla_attach_res = vanilla_attach()
        receipt["attach_vanilla_rc"] = vanilla_attach_res.returncode
        receipt["attach_vanilla_stderr_tail"] = (
            vanilla_attach_res.stderr or "")[-2000:]
        if vanilla_attach_res.returncode != 0:
            raise RuntimeError("vanilla attach failed rc=%d: %s"
                               % (vanilla_attach_res.returncode,
                                  (vanilla_attach_res.stderr or "")[-2000:]))
        state["vanilla"] = True

        clear_flows()
        establish_v = run_single_agent(
            "attack_engine/attack_slowloris.py",
            slowloris_args("evasive", DUR_ESTABLISH_2C, conns=20),
            DUR_ESTABLISH_2C)
        vanilla_est_path = WORK / "2c_vanilla_establish_flow.csv"
        est_dump_res = vanilla_dump(vanilla_est_path)
        establishment_dump_rc = est_dump_res.returncode
        establishment_dump_stderr_tail = (
            est_dump_res.stderr or "")[-2000:]
        tracked_v = _ports_in_rows(read_dump_rows(vanilla_est_path),
                                   8080, SRC_NORMAL)
        stats_pre_evict_v = vanilla_stats()
        opened_v = _as_int(_as_dict(establish_v["agent"]).get(
            "conns_opened", 0))
        if establishment_dump_rc != 0 or (opened_v > 0 and not tracked_v):
            test2c["vanilla"] = {
                "tracked_count": len(tracked_v),
                "tracked_from": "vanilla_flow_dump",
                "establishment_dump_rc": establishment_dump_rc,
                "establishment_dump_stderr_tail":
                    establishment_dump_stderr_tail,
                "after_dump_rc": None,
                "after_dump_stderr_tail": None,
                "stats_pre_evict": stats_pre_evict_v,
                "stats_post_evict": None,
                "establishment": establish_v["agent"],
                "establishment_rc": establish_v["agent_rc"],
            }
            raise RuntimeError(
                "2C vanilla establishment dump failed/empty "
                "rc=%d opened=%d tracked=%d stderr: %s"
                % (establishment_dump_rc, opened_v, len(tracked_v),
                   establishment_dump_stderr_tail))
        eviction_v = run_single_agent(
            "attack_engine/attack_lru_eviction.py",
            eviction_args(DUR_EVICTION_2C, workers=8), DUR_EVICTION_2C)
        stats_post_evict_v = vanilla_stats()
        vanilla_after_path = WORK / "2c_vanilla_after_flow.csv"
        after_dump_res = vanilla_dump(vanilla_after_path)
        after_dump_rc = after_dump_res.returncode
        after_dump_stderr_tail = (after_dump_res.stderr or "")[-2000:]
        survived_v = tracked_v & _ports_in_rows(
            read_dump_rows(vanilla_after_path), 8080, SRC_NORMAL)
        evict_delta_v = stats_delta(stats_pre_evict_v, stats_post_evict_v,
                                    VANILLA_STATS_KEYS)
        test2c["vanilla"] = {
            "tracked_count": len(tracked_v),
            "tracked_from": "vanilla_flow_dump",
            "survived_count": len(survived_v),
            "suspect_survival_rate": _rate(len(survived_v), len(tracked_v)),
            "admission_syn_filtered_delta": None,
            "flow_creates_delta": evict_delta_v.get("flow_creates", 0),
            "stats_delta_eviction": evict_delta_v,
            "establishment_dump_rc": establishment_dump_rc,
            "establishment_dump_stderr_tail": establishment_dump_stderr_tail,
            "after_dump_rc": after_dump_rc,
            "after_dump_stderr_tail": after_dump_stderr_tail,
            "stats_pre_evict": stats_pre_evict_v,
            "stats_post_evict": stats_post_evict_v,
            "establishment": establish_v["agent"],
            "establishment_rc": establish_v["agent_rc"],
            "eviction": eviction_v["agent"],
            "eviction_rc": eviction_v["agent_rc"],
            "eviction_stderr_tail": eviction_v["stderr_tail"],
        }

        vanilla_detach_res = vanilla_detach()
        if vanilla_detach_res.returncode != 0:
            raise RuntimeError("vanilla detach failed rc=%d: %s"
                               % (vanilla_detach_res.returncode,
                                  (vanilla_detach_res.stderr or "")[-2000:]))
        state["vanilla"] = False

        reattach_res = og_attach(enforce=0, bidir=1, ringbuf=0, force_t2=0)
        receipt["attach_og_reattach_rc"] = reattach_res.returncode
        receipt["attach_og_reattach_stderr_tail"] = (
            reattach_res.stderr or "")[-2000:]
        try:
            receipt["attach_og_reattach"] = parse_json_lastline(
                reattach_res.stdout)
        except ValueError as exc:
            receipt["attach_og_reattach"] = {
                "_parse_error": str(exc),
                "_stdout_tail": (reattach_res.stdout or "")[-2000:]}
        if reattach_res.returncode != 0:
            raise RuntimeError("og-attach reattach failed rc=%d: %s"
                               % (reattach_res.returncode,
                                  (reattach_res.stderr or "")[-2000:]))
        state["og"] = True
        og_set_config(enforce=0, bidir=0, admission=2, ringbuf=0,
                      force_t2=0, sticky_weight_x10=20, tier2_threshold=0)

        # 2D) Ringbuf bounded emission under force-t2 flood.
        # Fresh testbed first (nginx/backlog state carried from the 2C
        # segments starved the flood in the rerun): best-effort
        # og-detach, restart, re-attach OG (bidir0), then the existing
        # og_set_config below applies the 2D ringbuf/force-t2 config.
        try:
            detach_2d_res = og_detach()
            receipt["attach_og_2d_detach_rc"] = detach_2d_res.returncode
            receipt["attach_og_2d_detach_stderr_tail"] = (
                detach_2d_res.stderr or "")[-2000:]
        except Exception as exc:
            receipt["attach_og_2d_detach_rc"] = None
            receipt["attach_og_2d_detach_stderr_tail"] = "%s: %s" % (
                type(exc).__name__, exc)
        state["og"] = False
        restart_testbed(receipt, label="2d")
        reattach_2d_res = og_attach(enforce=0, bidir=0, ringbuf=0,
                                    force_t2=0)
        receipt["attach_og_2d_rc"] = reattach_2d_res.returncode
        receipt["attach_og_2d_stderr_tail"] = (
            reattach_2d_res.stderr or "")[-2000:]
        if reattach_2d_res.returncode != 0:
            raise RuntimeError("og-attach (2D restart) failed rc=%d: %s"
                               % (reattach_2d_res.returncode,
                                  (reattach_2d_res.stderr or "")[-2000:]))
        state["og"] = True
        og_set_config(force_t2=1, ringbuf=1, rate=RINGBUF_RATE_2D,
                      burst=RINGBUF_BURST_2D, admission=1, enforce=0)
        clear_flows()
        ringbuf_out = WORK / "ringbuf_events.jsonl"
        ringbuf_out.unlink(missing_ok=True)
        consumer_proc = subprocess.Popen(
            [str(LOADER), "og-read-ringbuf", PIN_DIR,
             "--duration", str(RINGBUF_DURATION_2D),
             "--out", str(ringbuf_out)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        flood = run_single_agent(
            "attack_engine/attack_http_flood.py",
            http_flood_args("baseline", DUR_FLOOD_2D, workers=8),
            DUR_FLOOD_2D)
        try:
            consumer_stdout, consumer_stderr = consumer_proc.communicate(
                timeout=60)
        except subprocess.TimeoutExpired:
            consumer_proc.kill()
            consumer_stdout, consumer_stderr = consumer_proc.communicate(
                timeout=10)
        try:
            consumer_parsed = parse_json_lastline(consumer_stdout)
        except ValueError as exc:
            consumer_parsed = {"_parse_error": str(exc),
                               "_stdout_tail": (consumer_stdout or "")[-2000:]}
        stats_2d = og_stats()
        emitted = _as_int(stats_2d.get("ringbuf_emitted", 0))
        rate_limited = _as_int(stats_2d.get("ringbuf_rate_limited", 0))
        cooldown_suppressed = _as_int(
            stats_2d.get("ringbuf_cooldown_suppressed", 0))
        suppressed = rate_limited + cooldown_suppressed
        bound_2d = (RINGBUF_BURST_2D + RINGBUF_RATE_2D * RINGBUF_DURATION_2D
                    + RINGBUF_BURST_2D)
        jsonl_count = 0
        if ringbuf_out.exists():
            with open(ringbuf_out, encoding="utf-8") as fh:
                jsonl_count = sum(1 for ln in fh if ln.strip())
        if emitted > 0:
            suppressed_ratio = suppressed / float(emitted)
            suppressed_gt_x10 = suppressed > 10 * emitted
        else:
            suppressed_ratio = None
            suppressed_gt_x10 = suppressed > 0
        receipt["test2d"] = {
            "ringbuf_emitted": emitted,
            "ringbuf_rate_limited": rate_limited,
            "ringbuf_cooldown_suppressed": cooldown_suppressed,
            "ringbuf_reserve_failed": _as_int(
                stats_2d.get("ringbuf_reserve_failed", 0)),
            "emitted_jsonl_count": jsonl_count,
            "bound": bound_2d,
            "emitted_within_bound": emitted <= bound_2d,
            "suppressed_ratio": suppressed_ratio,
            "suppressed_gt_emitted_x10": bool(suppressed_gt_x10),
            "flood": flood["agent"],
            "flood_rc": flood["agent_rc"],
            "flood_stderr_tail": flood["stderr_tail"],
            "consumer": consumer_parsed,
            "consumer_rc": consumer_proc.returncode,
            "consumer_stderr_tail": (consumer_stderr or "")[-2000:],
            "stats": stats_2d,
        }

        # 2E) Salt rotation: held connections keep expert assignment
        # across salt changes; new flows after rotation may differ.
        # Fresh testbed first (stale netns state breaks connects):
        # best-effort og-detach needs the live netns, so it runs before
        # the restart teardown; then re-attach OG (bidir0) on the fresh
        # testbed. The og_set_config below then applies 2E config.
        try:
            detach_2e_res = og_detach()
            receipt["attach_og_2e_detach_rc"] = detach_2e_res.returncode
            receipt["attach_og_2e_detach_stderr_tail"] = (
                detach_2e_res.stderr or "")[-2000:]
        except Exception as exc:
            receipt["attach_og_2e_detach_rc"] = None
            receipt["attach_og_2e_detach_stderr_tail"] = "%s: %s" % (
                type(exc).__name__, exc)
        state["og"] = False
        restart_testbed(receipt, label="2e")
        reattach_2e_res = og_attach(enforce=0, bidir=0, ringbuf=0,
                                    force_t2=0)
        receipt["attach_og_2e_rc"] = reattach_2e_res.returncode
        receipt["attach_og_2e_stderr_tail"] = (
            reattach_2e_res.stderr or "")[-2000:]
        if reattach_2e_res.returncode != 0:
            raise RuntimeError("og-attach (2E restart) failed rc=%d: %s"
                               % (reattach_2e_res.returncode,
                                  (reattach_2e_res.stderr or "")[-2000:]))
        state["og"] = True
        og_set_config(force_t2=0, ringbuf=0, admission=2, bidir=0)
        holder_code = (HOLDER_CODE_TEMPLATE
                       .replace("__VICTIM_IP__", VICTIM_IP)
                       .replace("__SRC_IP__", SRC_NORMAL)
                       .replace("__READY_PATH__", HOLDER_READY_PATH)
                       .replace("__HOLDER_CONNS__", str(HOLDER_CONNS_2E)))
        Path(HOLDER_READY_PATH).unlink(missing_ok=True)
        holder_proc = subprocess.Popen(
            ["ip", "netns", "exec", "og_att", VENV_PY, "-c", holder_code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        test2e = {"error": None}
        receipt["test2e"] = test2e
        try:
            tracked_ports = []
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                if Path(HOLDER_READY_PATH).exists():
                    try:
                        ready = json.loads(
                            Path(HOLDER_READY_PATH).read_text(
                                encoding="utf-8"))
                        tracked_ports = [int(p) for p in
                                         ready.get("ports", [])]
                        break
                    except (OSError, ValueError, TypeError):
                        tracked_ports = []
                if holder_proc.poll() is not None:
                    break
                time.sleep(0.5)
            if not tracked_ports:
                test2e["error"] = "holder ready file timeout/no ports"
                test2e["tracked_count"] = 0
                test2e["expert_changed_count"] = 0
                test2e["holder_success"] = None
                test2e["holder_total"] = None
                test2e["new_flow_expert_union"] = []
                test2e["per_epoch_distributions"] = []
                test2e["salts"] = SALTS_2E
            else:
                tracked_set = set(tracked_ports)
                flow_t0_path = WORK / "2e_t0_flow.csv"
                og_dump("flow", flow_t0_path)
                t0_rows = read_dump_rows(flow_t0_path)

                def _flow_key(row):
                    return tuple(str(row.get(name, "")).strip()
                                 for name in ("src_ip", "src_port",
                                              "dst_ip", "dst_port",
                                              "proto"))

                expert_t0 = {}
                for row in t0_rows:
                    port = _as_int(row.get("src_port", 0))
                    if port in tracked_set:
                        expert_t0[port] = _as_int(row.get("expert_id", 0))
                # Per-epoch snapshot logic: each epoch dumps the whole
                # flow table, which accumulates survivors from earlier
                # salts, so counting every non-tracked row per epoch
                # would make epochs 2-5 cumulative. Instead keep a
                # before-set of flow keys (seeded from the T0 dump):
                # snapshot keys immediately before each burst, count
                # ONLY after-burst rows whose key was not in the
                # before-set as that epoch's new flows, then roll the
                # before-set forward to the after-burst key set.
                before_keys = {_flow_key(row) for row in t0_rows}
                union_experts = set()
                per_epoch = []
                for salt in SALTS_2E:
                    og_set_config(salt=salt)
                    before_path = WORK / (
                        "2e_epoch_%d_before_flow.csv" % salt)
                    og_dump("flow", before_path)
                    before_keys = {_flow_key(row) for row in
                                   read_dump_rows(before_path)}
                    run_single_agent(
                        "attack_engine/benign_traffic.py",
                        benign_args(DUR_BENIGN_BURST_2E, 2, SRC_NORMAL),
                        DUR_BENIGN_BURST_2E)
                    epoch_path = WORK / ("2e_epoch_%d_flow.csv" % salt)
                    og_dump("flow", epoch_path)
                    distribution = {}
                    new_count = 0
                    after_rows = read_dump_rows(epoch_path)
                    after_keys = {_flow_key(row) for row in after_rows}
                    for row in after_rows:
                        if _flow_key(row) in before_keys:
                            continue
                        if _as_int(row.get("dst_port", -1)) not in (8080, 8443):
                            continue
                        if str(row.get("src_ip", "")).strip() != SRC_NORMAL:
                            continue
                        if _as_int(row.get("src_port", 0)) in tracked_set:
                            continue
                        expert = _as_int(row.get("expert_id", 0))
                        union_experts.add(expert)
                        distribution[str(expert)] = (
                            distribution.get(str(expert), 0) + 1)
                        new_count += 1
                    per_epoch.append({
                        "salt": salt, "new_flow_count": new_count,
                        "expert_distribution": distribution,
                    })
                    before_keys = after_keys
                final_flow_path = WORK / "2e_final_flow.csv"
                final_suspect_path = WORK / "2e_final_suspect.csv"
                og_dump("flow", final_flow_path)
                og_dump("suspect", final_suspect_path)
                expert_t1 = {}
                for row in read_dump_rows(final_flow_path):
                    port = _as_int(row.get("src_port", 0))
                    if port in tracked_set:
                        expert_t1[port] = _as_int(row.get("expert_id", 0))
                # Suspect map wins over flow map (live state) on overlap.
                for row in read_dump_rows(final_suspect_path):
                    port = _as_int(row.get("src_port", 0))
                    if port in tracked_set:
                        expert_t1[port] = _as_int(row.get("expert_id", 0))
                changed = sum(
                    1 for port, expert in expert_t0.items()
                    if port in expert_t1 and expert_t1[port] != expert)
                test2e.update({
                    "tracked_count": len(expert_t0),
                    "tracked_ports": sorted(tracked_ports),
                    "expert_changed_count": changed,
                    "new_flow_expert_union": sorted(union_experts),
                    "per_epoch_distributions": per_epoch,
                    "salts": SALTS_2E,
                })
        finally:
            holder_stdout = ""
            holder_stderr = ""
            if holder_proc.poll() is None:
                holder_proc.terminate()
            try:
                holder_stdout, holder_stderr = holder_proc.communicate(
                    timeout=20)
            except subprocess.TimeoutExpired:
                holder_proc.kill()
                holder_stdout, holder_stderr = holder_proc.communicate(
                    timeout=10)
            try:
                held = parse_json_lastline(holder_stdout)
            except ValueError as exc:
                held = {"_parse_error": str(exc),
                        "_stdout_tail": (holder_stdout or "")[-2000:]}
            test2e["holder"] = held
            test2e["holder_success"] = held.get("held_success")
            test2e["holder_total"] = held.get("held_total")
            test2e["holder_rc"] = holder_proc.returncode
            test2e["holder_stderr_tail"] = (holder_stderr or "")[-2000:]
            if test2e.get("tracked_count") is None:
                test2e["tracked_count"] = 0
            if test2e.get("expert_changed_count") is None:
                test2e["expert_changed_count"] = 0
            if "new_flow_expert_union" not in test2e:
                test2e["new_flow_expert_union"] = []
            if "per_epoch_distributions" not in test2e:
                test2e["per_epoch_distributions"] = []
            if "salts" not in test2e:
                test2e["salts"] = SALTS_2E

        # 2F) Concurrent slowloris saturation + benign probe.
        # Fresh testbed first (stale netns state breaks connects):
        # best-effort og-detach, restart, re-attach OG (bidir0), then
        # the existing og_set_config line applies 2F config.
        try:
            detach_2f_res = og_detach()
            receipt["attach_og_2f_detach_rc"] = detach_2f_res.returncode
            receipt["attach_og_2f_detach_stderr_tail"] = (
                detach_2f_res.stderr or "")[-2000:]
        except Exception as exc:
            receipt["attach_og_2f_detach_rc"] = None
            receipt["attach_og_2f_detach_stderr_tail"] = "%s: %s" % (
                type(exc).__name__, exc)
        state["og"] = False
        restart_testbed(receipt, label="2f")
        reattach_2f_res = og_attach(enforce=0, bidir=0, ringbuf=0,
                                    force_t2=0)
        receipt["attach_og_2f_rc"] = reattach_2f_res.returncode
        receipt["attach_og_2f_stderr_tail"] = (
            reattach_2f_res.stderr or "")[-2000:]
        if reattach_2f_res.returncode != 0:
            raise RuntimeError("og-attach (2F restart) failed rc=%d: %s"
                               % (reattach_2f_res.returncode,
                                  (reattach_2f_res.stderr or "")[-2000:]))
        state["og"] = True
        og_set_config(enforce=0, force_t2=0)
        clear_flows()
        # conns=200 (agent default 145 unchanged): 145 yielded only
        # ~118 held in nginx (accept/backlog dynamics, <128 capacity)
        # so the probe never starved; 200 saturates
        # worker_connections=128.
        sess_2f = session_agents([
            ("attack_slowloris", "attack_engine/attack_slowloris.py",
             slowloris_args("baseline", DUR_2F, conns=200)),
            ("benign_traffic", "attack_engine/benign_traffic.py",
             benign_args(DUR_2F, 2, SRC_NORMAL, probe_only=True,
                         probe_interval=1.0)),
        ], DUR_2F)
        probe_2f = _as_dict(sess_2f["agents"].get("benign_traffic"))
        probe_rate = _rate(probe_2f.get("http_200", 0),
                           probe_2f.get("flows_attempted", 0))
        receipt["test2f"] = {
            "agent": sess_2f["agents"].get("attack_slowloris", {}),
            "probe": probe_2f,
            "agent_rc": sess_2f["agent_rc"],
            "stderr_tail": sess_2f["stderr_tail"],
            "probe_success_rate": probe_rate,
            "below_030": bool(probe_rate < 0.30),
        }

        receipt["status"] = "success"
    except BaseException as exc:  # recorded, receipt still written below
        error = exc
        receipt["status"] = "failed"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        recorded_testbed_pids = read_recorded_testbed_pids()
        # Best-effort detach of whichever stack is currently attached,
        # BEFORE the teardown script runs (teardown itself only knows
        # the Phase 1 detach form).
        try:
            if state.get("og"):
                og_detach()
            elif state.get("vanilla"):
                vanilla_detach()
        except Exception:
            pass
        receipt["teardown_verification"] = run_teardown_and_verify(
            recorded_testbed_pids)
        try:
            write_receipts(receipt)
        except Exception as write_exc:
            if error is None:
                error = write_exc
                receipt["status"] = "failed"
                receipt["error"] = "%s: %s" % (type(write_exc).__name__,
                                               write_exc)
            print("run_phase2_verify: failed to write receipts: %s"
                  % write_exc, file=sys.stderr)
            try:
                RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
                with open(RECEIPT_JSON, "w", encoding="utf-8") as fh:
                    json.dump(receipt, fh, indent=2, sort_keys=True)
                    fh.write("\n")
            except Exception:
                pass

    if error is not None:
        raise error
    print("run_phase2_verify: receipts written to %s and %s"
          % (RECEIPT_JSON, RECEIPT_TXT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
