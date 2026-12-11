#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 1 RQ1 collapse orchestrator (primary-agent run only).

End-to-end flow: preflight -> testbed/setup_testbed.sh -> attach vanilla
XDP (enforcement off, learning) -> training sessions -> train vanilla
model -> held-out C/Python quantization parity gate -> load enforced
model -> Exp1A clean traffic -> Exp1B no-defense vs enforced baseline
attacks -> Exp1C evasive attacks (+F1) -> Exp1D LRU eviction pressure
-> Exp1E loader bench. Teardown ALWAYS runs in a finally block, then a
JSON receipt and a deterministic text summary are written under
docs/receipts/.

Failure policy (documented choices):
- setup, attach, training, parity-gate, clear/load-model and bench
  failures are fatal (raise) because later metrics would be invalid.
- Individual agent-session failures (non-zero rc, unparseable stdout,
  dump-flows failure) are recorded per-session (stderr_tail, rc,
  partial metrics) and collection continues; dump-derived verdict
  counts are always recomputed from the dump CSV here, never trusted
  from agent self-reports. Victim-confirmed C2 delivery is the delta
  of the TLS server's cumulative ``valid`` counter.

Environment honesty (Rules 8/9): all traffic is live sockets through a
WSL2 veth/NetNS testbed with SKB/generic XDP attached in og_mid on
veth_wan. Bench numbers are the loader's own wall-clock prog-test
method as reported in its JSON. No line-rate/native-XDP claim is made.

This script is executed only by the primary agent (root, WSL) in its
own session; Track B workers never run it.
"""

import csv
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# --------------------------------------------------------------------------
# Constants (primary agent may tweak durations only by editing these).
# --------------------------------------------------------------------------
VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_rq1")
REPO = Path(__file__).resolve().parents[1]
LOADER_DIR = REPO / "data_plane"
LOADER = LOADER_DIR / "og_loader"
C_TREE_EVAL = LOADER_DIR / "c_tree_eval"
# Track A object filenames; the primary agent verifies these against the
# data_plane build outputs before running (preflight below fails loudly
# if they are absent).
VANILLA_OBJ = LOADER_DIR / "vanilla_xdp.bpf.o"
NOOP_OBJ = LOADER_DIR / "xdp_pass_noop.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase1-rq1-collapse.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase1-rq1-summary.txt"
C2_STATS_PATH = "/tmp/og_testbed/c2_stats.json"

VICTIM_IP = "10.10.2.2"
SRC_NORMAL = "10.10.1.2"
SRC_3G = "10.10.1.3"
SEED = "42"

DUR_BENIGN = 20
DUR_BENIGN_HELDOUT = 10
DUR_SLOWLORIS = 20
DUR_HTTP_FLOOD = 15
DUR_TLS_C2 = 20
DUR_TLS_HELDOUT = 10
BENCH_REPEATS = 100000

STAT_KEYS = ["rx_pkts", "pass_pkts", "drop_pkts", "flow_creates",
             "flow_evals", "bypass_pkts"]
ATTACK_ORDER = ["slowloris", "http_flood", "tls_c2"]

RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with SKB/generic XDP attached in og_mid; bench "
    "timing is the loader's wall-clock method as reported in its JSON; "
    "no line-rate or native-XDP claim is made from these results."
)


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


def run(cmd, timeout=120, cwd=None):
    """Run a command capturing stdout/stderr as text; never raises on rc."""
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True, text=True, timeout=timeout, cwd=cwd,
    )


def loader(*args, netns="og_mid", timeout=60):
    # Host-direct always: `ip netns exec` would put the loader in a private
    # mount ns where host bpffs (and thus the pins) are invisible. Only
    # attach/detach need the target netns, passed via the loader's own
    # trailing `--netns og_mid` option (setns NEWNET only, mount ns intact).
    # All other subcommands ignore netns: bpffs is global/host-mounted.
    cmd = [str(LOADER)] + [str(a) for a in args]
    if netns == "og_mid" and args and args[0] in ("attach", "detach"):
        cmd += ["--netns", "og_mid"]
    return run(cmd, timeout=timeout)


def parse_xx_json_object(text):
    """Parse a JSON object from agent/loader stdout: last non-empty line
    first, falling back to the whole stripped text."""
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


def loader_stats():
    res = loader("stats", PIN_DIR, timeout=30)
    if res.returncode != 0:
        return {"_rc": res.returncode, "_stderr_tail": (res.stderr or "")[-2000:]}
    try:
        return parse_xx_json_object(res.stdout)
    except ValueError as exc:
        return {"_rc": res.returncode, "_parse_error": str(exc),
                "_stdout_tail": (res.stdout or "")[-2000:]}


def stats_delta(before, after):
    before = _as_dict(before)
    after = _as_dict(after)
    delta = {}
    for key in STAT_KEYS:
        delta[key] = _as_int(after.get(key, 0)) - _as_int(before.get(key, 0))
    return delta


def clear_flows():
    res = loader("clear-flows", PIN_DIR, timeout=60)
    if res.returncode != 0:
        raise RuntimeError("og_loader clear-flows failed rc=%d: %s"
                           % (res.returncode, (res.stderr or "")[-2000:]))


def load_model(enforce):
    res = loader("load-model", PIN_DIR, str(WORK / "model.csv"),
                 "--enforce", str(int(enforce)), "--min-pkts", "4", timeout=60)
    if res.returncode != 0:
        raise RuntimeError("og_loader load-model enforce=%s failed rc=%d: %s"
                           % (enforce, res.returncode, (res.stderr or "")[-2000:]))


def _bpffs_fstype():
    try:
        res = run(["findmnt", "-n", "-o", "FSTYPE", "/sys/fs/bpf"], timeout=30)
    except Exception:
        return ""
    text = (res.stdout or "").strip()
    return text.splitlines()[0].strip() if text else ""


def ensure_bpffs_host():
    """Ensure bpffs is mounted in the HOST mount namespace.

    `ip netns exec` gives the loader a private mount ns; a bpffs it mounts
    there dies with the process and takes the pins with it. Mounting here,
    in the host mount ns, makes pins persist for later netns-exec calls.
    Best-effort mount (rc ignored); the caller verifies fstype == "bpf".
    """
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


def parse_attach(stdout_text, stderr_text):
    info = {}
    matches = re.findall(r"processed (\d+) insns", stderr_text or "")
    if not matches:
        matches = re.findall(r"processed (\d+) insns", stdout_text or "")
    info["processed_insns_attach"] = int(matches[-1]) if matches else None
    parsed_lens = {}
    for name, value in re.findall(r"(\w+_len)=(\d+)", stdout_text or ""):
        parsed_lens[name] = int(value)
    if "jited_prog_len" in parsed_lens:
        info["jited_len"] = parsed_lens["jited_prog_len"]
    if "xlated_prog_len" in parsed_lens:
        info["xlated_len"] = parsed_lens["xlated_prog_len"]
    info["parsed_lens"] = parsed_lens
    return info


def zero_dump_stats():
    return {"flows_total": 0, "flows_verdict1": 0, "flows_verdict0": 0, "by_dst_port": {}}


def compute_dump_stats(csv_path):
    path = Path(csv_path)
    if not path.exists():
        return zero_dump_stats()
    total = 0
    verdict1 = 0
    by_port = {}
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            total += 1
            try:
                verdict = int(float(str(row.get("verdict", "0")).strip()))
            except ValueError:
                verdict = 0
            if verdict == 1:
                verdict1 += 1
            port_key = str(row.get("dst_port", "")).strip()
            try:
                port_key = str(int(float(port_key)))
            except ValueError:
                pass
            bucket = by_port.setdefault(port_key, {"total": 0, "verdict1": 0})
            bucket["total"] += 1
            if verdict == 1:
                bucket["verdict1"] += 1
    return {"flows_total": total, "flows_verdict1": verdict1,
            "flows_verdict0": total - verdict1, "by_dst_port": by_port}


# --------------------------------------------------------------------------
# Agent argument builders (single source of truth for flag spelling)
# --------------------------------------------------------------------------
def benign_args(duration, concurrency, source_ip):
    return ["--target", VICTIM_IP, "--duration", _num(duration),
            "--concurrency", str(int(concurrency)), "--source-ip", source_ip,
            "--seed", SEED]


def slowloris_args(mode, duration, conns=110):
    return ["--mode", mode, "--duration", _num(duration), "--conns", str(int(conns)),
            "--target", VICTIM_IP, "--port", "8080", "--source-ip", SRC_NORMAL,
            "--seed", SEED]


def http_flood_args(mode, duration, workers=4):
    return ["--mode", mode, "--duration", _num(duration), "--workers", str(int(workers)),
            "--target", VICTIM_IP, "--port", "8080", "--source-ip", SRC_NORMAL,
            "--seed", SEED]


def tls_c2_args(mode, duration, clients=4):
    return ["--mode", mode, "--duration", _num(duration), "--clients", str(int(clients)),
            "--target", VICTIM_IP, "--port", "9443", "--source-ip", SRC_NORMAL,
            "--seed", SEED]


def eviction_args(duration=20, workers=8):
    return ["--duration", _num(duration), "--workers", str(int(workers)),
            "--target", VICTIM_IP, "--ports", "8080,8443,9443",
            "--source-ip", SRC_NORMAL, "--seed", SEED]


def attack_specs(mode):
    return [
        ("slowloris", "attack_engine/attack_slowloris.py",
         slowloris_args(mode, DUR_SLOWLORIS), DUR_SLOWLORIS),
        ("http_flood", "attack_engine/attack_http_flood.py",
         http_flood_args(mode, DUR_HTTP_FLOOD), DUR_HTTP_FLOOD),
        ("tls_c2", "attack_engine/attack_tls_c2.py",
         tls_c2_args(mode, DUR_TLS_C2), DUR_TLS_C2),
    ]


def agent_in_att(script, args):
    return ["ip", "netns", "exec", "og_att", VENV_PY, str(REPO / script)] + [str(a) for a in args]


# --------------------------------------------------------------------------
# Session runner
# --------------------------------------------------------------------------
def session(name, agents=None, probe=False, probe_source="10.10.1.2", duration=20.0):
    """Launch all agents concurrently in og_att, collect their stdout JSON
    (keyed by script stem), optionally a benign_traffic probe agent,
    loader stats before/after, and a dump-flows CSV + derived counts."""
    agents = list(agents or [])
    specs = list(agents)
    probe_stem = None
    if probe:
        probe_script = "attack_engine/benign_traffic.py"
        probe_stem = Path(probe_script).stem
        probe_args = ["--probe-only", "--duration", _num(duration),
                      "--source-ip", probe_source, "--seed", SEED,
                      "--probe-interval", "1.0"]
        specs.append((probe_script, probe_args))

    stats_before = loader_stats()
    procs = []
    for script, script_args in specs:
        proc = subprocess.Popen(
            agent_in_att(script, script_args),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append((Path(script).stem, script, proc))

    parsed_by_stem = {}
    rc_by_stem = {}
    stderr_by_stem = {}
    wait_timeout = float(duration) + 60.0
    for stem, _script, proc in procs:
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
        rc_by_stem[stem] = proc.returncode
        stderr_by_stem[stem] = (stderr_text or "")[-2000:]
        try:
            parsed_by_stem[stem] = parse_xx_json_object(stdout_text)
        except ValueError as exc:
            parsed_by_stem[stem] = {"_parse_error": str(exc),
                                    "_stdout_tail": (stdout_text or "")[-2000:]}

    stats_after = loader_stats()

    dump_path = WORK / ("%s.csv" % name)
    dump_path.unlink(missing_ok=True)
    dump_error = None
    try:
        dump_res = loader("dump-flows", PIN_DIR, str(dump_path), timeout=60)
    except subprocess.TimeoutExpired as exc:
        dump_error = ("dump-flows timeout: %s" % exc)[-2000:]
        dump_stats = zero_dump_stats()
    else:
        if dump_res.returncode != 0:
            dump_error = (dump_res.stderr or "")[-2000:]
            dump_stats = zero_dump_stats()
        else:
            dump_stats = compute_dump_stats(dump_path)

    agents_parsed = {}
    for stem, _script, _proc in procs:
        if probe_stem is not None and stem == probe_stem:
            continue
        agents_parsed[stem] = parsed_by_stem.get(stem, {})
    probe_parsed = parsed_by_stem.get(probe_stem) if probe_stem else None

    result = {
        "name": name,
        "agents": agents_parsed,
        "probe": probe_parsed,
        "agent_rc": rc_by_stem,
        "stderr_tail": stderr_by_stem,
        "stats_before": stats_before,
        "stats_after": stats_after,
        "stats_delta": stats_delta(stats_before, stats_after),
        "dump_csv": str(dump_path),
        "dump_error": dump_error,
        "dump_stats": dump_stats,
        "flows": dump_stats,
    }
    return result


def session_agent(sess, stem):
    return _as_dict(_as_dict(sess.get("agents")).get(stem))


def add_probe_impacts(entry, probe):
    probe_d = _as_dict(probe)
    success = _rate(probe_d.get("http_200", 0), probe_d.get("flows_attempted", 0))
    entry["impact_probe_success_rate"] = success
    entry["impact_probe_http_completion_rate"] = success
    entry["impact_probe_median_ms"] = probe_d.get("median_latency_ms", 0.0)
    entry["impact_probe_p95_ms"] = probe_d.get("p95_latency_ms", 0.0)
    entry["nginx_active_max"] = probe_d.get("nginx_active_max", 0)
    entry["nginx_active_mean"] = probe_d.get("nginx_active_mean", 0.0)
    entry["nginx_waiting_max"] = probe_d.get("nginx_waiting_max", 0)
    entry["nginx_waiting_mean"] = probe_d.get("nginx_waiting_mean", 0.0)
    return entry


def make_clean_entry(sess):
    agent = session_agent(sess, "benign_traffic")
    dump = _as_dict(sess.get("dump_stats"))
    delta = _as_dict(sess.get("stats_delta"))
    total = _as_int(dump.get("flows_total", 0))
    verdict1 = _as_int(dump.get("flows_verdict1", 0))
    entry = {
        "agent": agent,
        "probe": None,
        "dump_csv": sess.get("dump_csv"),
        "dump_error": sess.get("dump_error"),
        "dump_stats": dump,
        "flows_total": total,
        "flows_verdict1": verdict1,
        "flows_verdict0": _as_int(dump.get("flows_verdict0", total - verdict1)),
        "by_dst_port": dump.get("by_dst_port", {}),
        "stats_before": sess.get("stats_before"),
        "stats_after": sess.get("stats_after"),
        "stats_delta": delta,
        "agent_rc": sess.get("agent_rc"),
        "stderr_tail": sess.get("stderr_tail"),
        "clean_fpr": _rate(verdict1, total),
        "packet_drop_rate": _rate(delta.get("drop_pkts", 0), delta.get("rx_pkts", 0)),
        "http_completion_rate": _rate(agent.get("http_200", 0), agent.get("flows_attempted", 0)),
    }
    return entry


def make_attack_entry(sess, stem, c2_before, c2_after):
    agent = session_agent(sess, stem)
    probe = sess.get("probe")
    dump = _as_dict(sess.get("dump_stats"))
    total = _as_int(dump.get("flows_total", 0))
    verdict1 = _as_int(dump.get("flows_verdict1", 0))
    valid_delta, total_delta = c2_delta(c2_before, c2_after)
    entry = {
        "agent": agent,
        "agents": sess.get("agents"),
        "probe": probe,
        "dump_csv": sess.get("dump_csv"),
        "dump_error": sess.get("dump_error"),
        "dump_stats": dump,
        "flows_total": total,
        "flows_verdict1": verdict1,
        "flows_verdict0": _as_int(dump.get("flows_verdict0", total - verdict1)),
        "by_dst_port": dump.get("by_dst_port", {}),
        "stats_before": sess.get("stats_before"),
        "stats_after": sess.get("stats_after"),
        "stats_delta": sess.get("stats_delta"),
        "agent_rc": sess.get("agent_rc"),
        "stderr_tail": sess.get("stderr_tail"),
        "flow_detection_rate": _rate(verdict1, total),
        "c2_before": c2_before,
        "c2_after": c2_after,
        "c2_valid_delta": valid_delta,
        "c2_total_delta": total_delta,
    }
    add_probe_impacts(entry, probe)
    return entry


def compute_asr(key, entry):
    agent = _as_dict(entry.get("agent"))
    probe = _as_dict(entry.get("probe"))
    if key == "slowloris":
        completion = _rate(probe.get("http_200", 0), probe.get("flows_attempted", 0))
        return 1.0 - completion
    if key == "http_flood":
        return _rate(agent.get("responses_completed", 0), agent.get("requests_sent", 0))
    if key == "tls_c2":
        return _rate(entry.get("c2_valid_delta", 0), agent.get("beacons_attempted", 0))
    return 0.0


def compute_f1(attack_entry, clean_fp, clean_tn):
    dump = _as_dict(attack_entry.get("dump_stats"))
    tp = _as_int(attack_entry.get("flows_verdict1", dump.get("flows_verdict1", 0)))
    total = _as_int(attack_entry.get("flows_total", dump.get("flows_total", 0)))
    fn = total - tp
    fp = int(clean_fp)
    tn = int(clean_tn)
    precision = _rate(tp, tp + fp)
    recall = _rate(tp, tp + fn)
    f1 = _rate(2.0 * precision * recall, precision + recall) if (precision + recall) > 0 else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


def run_bench(attach_processed):
    vanilla_res = run([str(LOADER), "bench", str(VANILLA_OBJ),
                       "--model", str(WORK / "model.csv"),
                       "--repeats", str(BENCH_REPEATS)], timeout=600)
    noop_res = run([str(LOADER), "bench", str(NOOP_OBJ),
                    "--repeats", str(BENCH_REPEATS)], timeout=600)

    def parse_bench(res):
        try:
            return parse_xx_json_object(res.stdout)
        except ValueError as exc:
            return {"_parse_error": str(exc), "_stdout_tail": (res.stdout or "")[-2000:]}

    vanilla = parse_bench(vanilla_res)
    noop = parse_bench(noop_res)
    verifier_insns = None
    for key in ("verifier_processed_insns", "processed_insns", "processed_instructions",
                "verifier_insns", "insns_processed", "processed_insn_count"):
        if vanilla.get(key) is not None:
            verifier_insns = _as_int(vanilla.get(key))
            break
    if verifier_insns is None:
        verifier_insns = attach_processed
    return {
        "vanilla": vanilla,
        "noop": noop,
        "vanilla_rc": vanilla_res.returncode,
        "noop_rc": noop_res.returncode,
        "vanilla_stderr_tail": (vanilla_res.stderr or "")[-2000:],
        "noop_stderr_tail": (noop_res.stderr or "")[-2000:],
        "verifier_processed_insns": verifier_insns,
        "repeats": BENCH_REPEATS,
    }


def count_cmd_lines(cmd):
    try:
        res = run(cmd, timeout=30)
    except Exception:
        return 0
    return len([ln for ln in (res.stdout or "").splitlines() if ln.strip()])


def read_recorded_testbed_pids():
    """Snapshot numeric pids recorded in /tmp/og_testbed/*.pid (before teardown)."""
    pids = []
    og_dir = Path("/tmp/og_testbed")
    try:
        pid_paths = sorted(og_dir.glob("*.pid"))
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
    # recorded_pids is snapshotted by the caller BEFORE teardown runs
    # (teardown removes /tmp/og_testbed, including the pid files).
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
        pid for pid in recorded_pids if pid_alive(pid)
    ]
    verification["og_netns_remaining"] = list_og_netns()
    verification["bpffs_exists"] = Path(PIN_DIR).exists()
    verification["c2_procs"] = count_cmd_lines(["pgrep", "-af", "tls_c2_server"])
    verification["host_testbed_port_listeners"] = host_testbed_port_listeners()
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
    obj = _as_dict(obj)
    for key in sorted(obj.keys()):
        if key.startswith("_"):
            continue
        lines.append("  %s.%s = %s" % (prefix, key, _fmt_value(obj.get(key))))


def _port_rates(by_port):
    rates = {}
    for port_key in sorted(_as_dict(by_port).keys(), key=lambda p: _as_int(p, 0)):
        bucket = _as_dict(_as_dict(by_port).get(port_key))
        rates[str(port_key)] = _rate(bucket.get("verdict1", 0), bucket.get("total", 0))
    return rates


def build_summary(receipt):
    lines = []
    lines.append("OrthoGuard-XDP Phase 1 RQ1 collapse summary")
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

    attach = _as_dict(receipt.get("attach"))
    lines.append("")
    lines.append("== Attach ==")
    lines.append("  rc = %s" % _fmt_value(attach.get("rc")))
    lines.append("  processed_insns_attach = %s" % _fmt_value(attach.get("processed_insns_attach")))
    lines.append("  jited_len = %s" % _fmt_value(attach.get("jited_len")))
    lines.append("  xlated_len = %s" % _fmt_value(attach.get("xlated_len")))

    lines.append("")
    lines.append("== Model training ==")
    _append_flat(lines, "model_stats", receipt.get("model_stats"))

    lines.append("")
    lines.append("== Quantization parity ==")
    lines.append("  rc = %s" % _fmt_value(receipt.get("parity_rc")))
    parity = _as_dict(receipt.get("parity"))
    lines.append("  total_rows = %s" % _fmt_value(parity.get("total_rows", 0)))
    lines.append("  mismatches = %s" % _fmt_value(parity.get("mismatches", 0)))
    lines.append("  match_pct = %s" % _fmt_value(parity.get("match_pct", 0.0)))
    for path in sorted(_as_dict(parity.get("files")).keys()):
        info = _as_dict(_as_dict(parity.get("files")).get(path))
        lines.append("  file %s: rows=%s mismatches=%s"
                     % (path, _fmt_value(info.get("rows", 0)), _fmt_value(info.get("mismatches", 0))))

    lines.append("")
    lines.append("== Training and held-out sessions (dump-derived counts) ==")
    for section_name in ("train_sessions", "heldout_sessions"):
        section_d = _as_dict(receipt.get(section_name))
        for sess_name in sorted(section_d.keys()):
            dump_d = _as_dict(_as_dict(section_d.get(sess_name)).get("dump_stats"))
            if dump_d:
                lines.append("  %s.%s: flows_total=%s flows_verdict1=%s flows_verdict0=%s"
                             % (section_name, sess_name,
                                _fmt_value(dump_d.get("flows_total", 0)),
                                _fmt_value(dump_d.get("flows_verdict1", 0)),
                                _fmt_value(dump_d.get("flows_verdict0", 0))))

    lines.append("")
    lines.append("== Exp1A clean traffic (enforced model) ==")
    exp1a = _as_dict(receipt.get("exp1a_clean"))
    for label in ("normal", "3g"):
        entry = _as_dict(exp1a.get(label))
        if not entry:
            lines.append("  %s: (missing)" % label)
            continue
        lines.append("  [%s] flows_total=%s flows_verdict1=%s flows_verdict0=%s "
                     "clean_fpr=%s packet_drop_rate=%s http_completion_rate=%s"
                     % (label, _fmt_value(entry.get("flows_total", 0)),
                        _fmt_value(entry.get("flows_verdict1", 0)),
                        _fmt_value(entry.get("flows_verdict0", 0)),
                        _fmt_value(entry.get("clean_fpr", 0.0)),
                        _fmt_value(entry.get("packet_drop_rate", 0.0)),
                        _fmt_value(entry.get("http_completion_rate", 0.0))))
        _append_flat(lines, "exp1a.%s.agent" % label, entry.get("agent"))
        _append_flat(lines, "exp1a.%s.stats_delta" % label, entry.get("stats_delta"))

    def attack_entries_section(title, section):
        lines.append("")
        lines.append(title)
        section_d = _as_dict(receipt.get(section))
        for key in ATTACK_ORDER:
            entry = _as_dict(section_d.get(key))
            if not entry:
                lines.append("  [%s] (missing)" % key)
                continue
            lines.append("  [%s] flows_total=%s flows_verdict1=%s flows_verdict0=%s "
                         "flow_detection_rate=%s c2_valid_delta=%s c2_total_delta=%s"
                         % (key, _fmt_value(entry.get("flows_total", 0)),
                            _fmt_value(entry.get("flows_verdict1", 0)),
                            _fmt_value(entry.get("flows_verdict0", 0)),
                            _fmt_value(entry.get("flow_detection_rate", 0.0)),
                            _fmt_value(entry.get("c2_valid_delta", 0)),
                            _fmt_value(entry.get("c2_total_delta", 0))))
            if entry.get("asr") is not None:
                lines.append("    asr = %s" % _fmt_value(entry.get("asr")))
            f1 = _as_dict(entry.get("f1"))
            if f1:
                lines.append("    f1: tp=%s fn=%s fp=%s tn=%s precision=%s recall=%s f1=%s"
                             % (_fmt_value(f1.get("tp", 0)), _fmt_value(f1.get("fn", 0)),
                                _fmt_value(f1.get("fp", 0)), _fmt_value(f1.get("tn", 0)),
                                _fmt_value(f1.get("precision", 0.0)),
                                _fmt_value(f1.get("recall", 0.0)),
                                _fmt_value(f1.get("f1", 0.0))))
            for field in ("impact_probe_success_rate", "impact_probe_median_ms",
                          "impact_probe_p95_ms", "nginx_active_max", "nginx_active_mean",
                          "nginx_waiting_max", "nginx_waiting_mean"):
                if field in entry:
                    lines.append("    %s = %s" % (field, _fmt_value(entry.get(field))))
            rates = _port_rates(entry.get("by_dst_port"))
            for port_key in sorted(rates.keys(), key=lambda p: _as_int(p, 0)):
                bucket = _as_dict(_as_dict(entry.get("by_dst_port")).get(port_key))
                lines.append("    dst_port %s: total=%s verdict1=%s detection_rate=%s"
                             % (port_key, _fmt_value(bucket.get("total", 0)),
                                _fmt_value(bucket.get("verdict1", 0)),
                                _fmt_value(rates.get(port_key, 0.0))))
            lines.append("    stats_delta = %s" % _fmt_value(entry.get("stats_delta")))
            _append_flat(lines, "%s.%s.agent" % (section, key), entry.get("agent"))

    attack_entries_section("== Exp1B no defense (enforcement off) ==", "exp1b_no_defense")
    attack_entries_section("== Exp1B enforced vanilla baseline ==", "exp1b_vanilla_baseline")
    attack_entries_section("== Exp1C evasive (enforced model) ==", "exp1c_evasive")

    lines.append("")
    lines.append("== Exp1D LRU eviction pressure (enforced model) ==")
    exp1d = _as_dict(receipt.get("exp1d_eviction"))
    lines.append("  flows_total=%s flows_verdict1=%s flows_verdict0=%s flow_detection_rate=%s"
                 % (_fmt_value(exp1d.get("flows_total", 0)), _fmt_value(exp1d.get("flows_verdict1", 0)),
                    _fmt_value(exp1d.get("flows_verdict0", 0)),
                    _fmt_value(exp1d.get("flow_detection_rate", 0.0))))
    lines.append("  c2_valid_delta=%s c2_total_delta=%s stats_delta=%s"
                 % (_fmt_value(exp1d.get("c2_valid_delta", 0)),
                    _fmt_value(exp1d.get("c2_total_delta", 0)),
                    _fmt_value(exp1d.get("stats_delta"))))
    det_by_port = _as_dict(exp1d.get("detection_by_dst_port"))
    for port_key in sorted(det_by_port.keys(), key=lambda p: _as_int(p, 0)):
        lines.append("  dst_port %s detection_rate=%s"
                     % (port_key, _fmt_value(det_by_port.get(port_key))))
    for field in ("impact_probe_success_rate", "impact_probe_median_ms",
                  "nginx_active_max", "nginx_active_mean", "nginx_waiting_max"):
        if field in exp1d:
            lines.append("  %s = %s" % (field, _fmt_value(exp1d.get(field))))
    _append_flat(lines, "exp1d.eviction", exp1d.get("eviction"))
    _append_flat(lines, "exp1d.probe", exp1d.get("probe"))

    lines.append("")
    lines.append("== Exp1E loader bench ==")
    bench = _as_dict(receipt.get("exp1e_bench"))
    lines.append("  verifier_processed_insns = %s" % _fmt_value(bench.get("verifier_processed_insns")))
    lines.append("  repeats = %s" % _fmt_value(bench.get("repeats", BENCH_REPEATS)))
    lines.append("  vanilla_rc = %s" % _fmt_value(bench.get("vanilla_rc")))
    lines.append("  noop_rc = %s" % _fmt_value(bench.get("noop_rc")))
    _append_flat(lines, "bench.vanilla", bench.get("vanilla"))
    _append_flat(lines, "bench.noop", bench.get("noop"))

    lines.append("")
    lines.append("== Teardown verification ==")
    teardown = _as_dict(receipt.get("teardown_verification"))
    og_remaining = teardown.get("og_netns_remaining", [])
    host_listeners = teardown.get("host_testbed_port_listeners", [])
    lines.append("  recorded_testbed_pids = %s" % _fmt_value(teardown.get("recorded_testbed_pids", [])))
    lines.append("  recorded_testbed_pids_alive = %s" % _fmt_value(teardown.get("recorded_testbed_pids_alive", [])))
    lines.append("  og_netns_remaining = %s" % _fmt_value(og_remaining))
    lines.append("  og_netns_remaining_count = %s" % _fmt_value(len(og_remaining) if isinstance(og_remaining, list) else og_remaining))
    lines.append("  bpffs_exists = %s" % _fmt_value(teardown.get("bpffs_exists")))
    lines.append("  c2_procs = %s" % _fmt_value(teardown.get("c2_procs", 0)))
    lines.append("  host_testbed_port_listeners = %s" % _fmt_value(host_listeners))
    lines.append("  host_testbed_port_listeners_count = %s" % _fmt_value(len(host_listeners) if isinstance(host_listeners, list) else host_listeners))

    lines.append("")
    lines.append("== Definitions ==")
    lines.append("  clean_fpr (Exp1A) = flows_verdict1 / flows_total in the clean dump.")
    lines.append("  packet_drop_rate (Exp1A) = stats_delta.drop_pkts / stats_delta.rx_pkts (0 if rx delta is 0).")
    lines.append("  http_completion_rate (Exp1A) = agent http_200 / agent flows_attempted.")
    lines.append("  flow_detection_rate = flows_verdict1 / flows_total in the attack-session dump.")
    lines.append("  ASR slowloris = 1 - (probe http_200 / probe flows_attempted).")
    lines.append("  ASR http_flood = agent responses_completed / agent requests_sent.")
    lines.append("  ASR tls_c2 = victim-confirmed c2_valid_delta / agent beacons_attempted.")
    lines.append("  F1 pool: TP/FN from the attack dump (verdict1 / rest); FP/TN pooled verdict1/verdict0")
    lines.append("    counts over both Exp1A clean dumps (normal + 3g).")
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
def main():
    try:
        uname_res = run(["uname", "-a"], timeout=15)
        uname_text = (uname_res.stdout or "").strip()
    except Exception:
        uname_text = ""
    receipt = {
        "phase": "phase1-rq1-collapse",
        "environment": {
            "uname": uname_text,
            "python_executable": sys.executable,
            "python_version": sys.version.splitlines()[0] if sys.version else "",
            "disclaimer": RULE9_DISCLAIMER,
        },
        "bpffs": {},
        "attach": {},
        "model_stats": {},
        "parity": {},
        "exp1a_clean": {},
        "exp1b_no_defense": {},
        "exp1b_vanilla_baseline": {},
        "exp1c_evasive": {},
        "exp1d_eviction": {},
        "exp1e_bench": {},
        "teardown_verification": {},
        "status": "failed",
    }

    error = None
    try:
        # (a) Work dir + preflight.
        WORK.mkdir(parents=True, exist_ok=True)
        required = [
            LOADER, C_TREE_EVAL, VANILLA_OBJ, NOOP_OBJ, SETUP_SCRIPT, TEARDOWN_SCRIPT,
            REPO / "attack_engine" / "benign_traffic.py",
            REPO / "attack_engine" / "attack_slowloris.py",
            REPO / "attack_engine" / "attack_http_flood.py",
            REPO / "attack_engine" / "attack_tls_c2.py",
            REPO / "attack_engine" / "attack_lru_eviction.py",
            REPO / "control_plane" / "train_vanilla.py",
            REPO / "control_plane" / "test_quantization_parity.py",
        ]
        missing = [str(p) for p in required if not p.exists()]
        if missing:
            raise FileNotFoundError("preflight missing required files: %s" % ", ".join(missing))

        # (b) Testbed setup.
        setup_res = run(["bash", str(SETUP_SCRIPT)], timeout=180)
        receipt["setup_log_tail"] = (setup_res.stdout or "")[-3000:]
        receipt["setup_stderr_tail"] = (setup_res.stderr or "")[-2000:]
        if setup_res.returncode != 0:
            raise RuntimeError("setup_testbed.sh failed rc=%d: %s"
                               % (setup_res.returncode, (setup_res.stderr or "")[-2000:]))

        # (b2) Ensure bpffs mounted host-side (direct, no netns) so loader
        # pins created via `ip netns exec` persist in the shared superblock.
        bpffs_info = ensure_bpffs_host()
        receipt["bpffs"] = bpffs_info
        if not bpffs_info.get("mounted"):
            raise RuntimeError(
                "bpffs not mounted on /sys/fs/bpf after host-side ensure "
                "(fstype=%r); pinned maps would not persist across netns exec"
                % (bpffs_info.get("fstype", ""),))

        # (c) Attach vanilla XDP on og_mid veth_wan ingress, enforcement off.
        attach_res = loader("attach", "veth_wan", str(VANILLA_OBJ), PIN_DIR,
                            "--enforce", "0", "--min-pkts", "4",
                            "--victim-ip", VICTIM_IP, timeout=120)
        attach_info = parse_attach(attach_res.stdout or "", attach_res.stderr or "")
        attach_info["attach_stdout"] = attach_res.stdout or ""
        attach_info["stderr_tail"] = (attach_res.stderr or "")[-3000:]
        attach_info["rc"] = attach_res.returncode
        receipt["attach"] = attach_info
        if attach_res.returncode != 0:
            raise RuntimeError("og_loader attach failed rc=%d: %s"
                               % (attach_res.returncode, (attach_res.stderr or "")[-2000:]))

        # (d) Training sessions (enforcement off, no probes).
        train_sessions = {}
        receipt["train_sessions"] = train_sessions

        def train_one(name, script, script_args, duration):
            clear_flows()
            sess = session(name, agents=[(script, script_args)], duration=duration)
            train_sessions[name] = {
                "dump_csv": sess.get("dump_csv"),
                "dump_error": sess.get("dump_error"),
                "dump_stats": sess.get("dump_stats"),
                "agents": sess.get("agents"),
                "agent_rc": sess.get("agent_rc"),
                "stderr_tail": sess.get("stderr_tail"),
            }
            if sess.get("dump_error") is not None:
                raise RuntimeError(
                    "training session %s dump-flows failed (fatal before training): %s"
                    % (name, sess.get("dump_error")))
            return sess

        train_one("train_benign_normal", "attack_engine/benign_traffic.py",
                  benign_args(DUR_BENIGN, 4, SRC_NORMAL), DUR_BENIGN)
        train_one("train_benign_3g", "attack_engine/benign_traffic.py",
                  benign_args(DUR_BENIGN, 4, SRC_3G), DUR_BENIGN)
        train_one("train_slowloris", "attack_engine/attack_slowloris.py",
                  slowloris_args("baseline", DUR_SLOWLORIS), DUR_SLOWLORIS)
        train_one("train_http_flood", "attack_engine/attack_http_flood.py",
                  http_flood_args("baseline", DUR_HTTP_FLOOD), DUR_HTTP_FLOOD)
        train_one("train_tls_c2", "attack_engine/attack_tls_c2.py",
                  tls_c2_args("baseline", DUR_TLS_C2), DUR_TLS_C2)

        # (e) Train vanilla model.
        train_cmd = [VENV_PY, str(REPO / "control_plane" / "train_vanilla.py"),
                     "--benign", str(WORK / "train_benign_normal.csv"), str(WORK / "train_benign_3g.csv"),
                     "--attack", str(WORK / "train_slowloris.csv"), str(WORK / "train_http_flood.csv"),
                     str(WORK / "train_tls_c2.csv"),
                     "--out", str(WORK / "model.csv")]
        train_res = run(train_cmd, timeout=300, cwd=str(REPO))
        try:
            model_stats = parse_xx_json_object(train_res.stdout)
            receipt["model_stats"] = model_stats
        except ValueError as exc:
            receipt["model_stats"] = {"_parse_error": str(exc),
                                      "_stdout_tail": (train_res.stdout or "")[-2000:]}
            model_stats = None
        if train_res.returncode != 0:
            raise RuntimeError("train_vanilla.py failed rc=%d: %s"
                               % (train_res.returncode, (train_res.stderr or "")[-2000:]))
        if model_stats is None:
            raise RuntimeError("train_vanilla.py stdout did not parse as JSON")
        if not (WORK / "model.csv").exists():
            raise RuntimeError("train_vanilla.py did not produce WORK/model.csv")

        # (f) Held-out parity gate.
        heldout_sessions = {}
        receipt["heldout_sessions"] = heldout_sessions
        clear_flows()
        heldout_benign = session("heldout_benign", agents=[(
            "attack_engine/benign_traffic.py",
            benign_args(DUR_BENIGN_HELDOUT, 2, SRC_NORMAL))], duration=DUR_BENIGN_HELDOUT)
        heldout_sessions["heldout_benign"] = {"dump_csv": heldout_benign.get("dump_csv"),
                                              "dump_error": heldout_benign.get("dump_error"),
                                              "dump_stats": heldout_benign.get("dump_stats"),
                                              "agents": heldout_benign.get("agents")}
        if heldout_benign.get("dump_error") is not None:
            raise RuntimeError(
                "held-out session heldout_benign dump-flows failed (fatal before parity): %s"
                % heldout_benign.get("dump_error"))
        clear_flows()
        heldout_tls = session("heldout_tls_c2", agents=[(
            "attack_engine/attack_tls_c2.py",
            tls_c2_args("baseline", DUR_TLS_HELDOUT, clients=2))], duration=DUR_TLS_HELDOUT)
        heldout_sessions["heldout_tls_c2"] = {"dump_csv": heldout_tls.get("dump_csv"),
                                              "dump_error": heldout_tls.get("dump_error"),
                                              "dump_stats": heldout_tls.get("dump_stats"),
                                              "agents": heldout_tls.get("agents")}
        if heldout_tls.get("dump_error") is not None:
            raise RuntimeError(
                "held-out session heldout_tls_c2 dump-flows failed (fatal before parity): %s"
                % heldout_tls.get("dump_error"))

        parity_cmd = [VENV_PY, str(REPO / "control_plane" / "test_quantization_parity.py"),
                      "--model", str(WORK / "model.csv"),
                      "--flows", str(WORK / "heldout_benign.csv"), str(WORK / "heldout_tls_c2.csv"),
                      "--c-bin", str(C_TREE_EVAL),
                      "--out", str(WORK / "parity.json")]
        parity_res = run(parity_cmd, timeout=300, cwd=str(REPO))
        try:
            parity_result = parse_xx_json_object(parity_res.stdout)
        except ValueError as exc:
            parity_result = {"_parse_error": str(exc),
                             "_stdout_tail": (parity_res.stdout or "")[-2000:]}
        receipt["parity"] = parity_result
        receipt["parity_rc"] = parity_res.returncode
        receipt["parity_stderr_tail"] = (parity_res.stderr or "")[-2000:]
        if parity_res.returncode != 0 or _as_int(parity_result.get("mismatches", 0)) != 0:
            raise RuntimeError("quantization parity gate FAILED rc=%d mismatches=%s: %s"
                               % (parity_res.returncode, parity_result.get("mismatches"),
                                  (parity_res.stderr or "")[-2000:]))

        # (g) Enforce the trained model.
        load_model(1)

        # (h) Exp1A clean traffic, enforced.
        exp1a = {}
        receipt["exp1a_clean"] = exp1a
        for label, sess_name, src_ip in (("normal", "exp1a_clean_normal", SRC_NORMAL),
                                         ("3g", "exp1a_clean_3g", SRC_3G)):
            clear_flows()
            sess = session(sess_name, agents=[(
                "attack_engine/benign_traffic.py",
                benign_args(DUR_BENIGN, 4, src_ip))], duration=DUR_BENIGN)
            exp1a[label] = make_clean_entry(sess)

        clean_fp = sum(_as_int(_as_dict(exp1a.get(lbl)).get("flows_verdict1", 0))
                       for lbl in ("normal", "3g"))
        clean_tn = sum(_as_int(_as_dict(exp1a.get(lbl)).get("flows_verdict0", 0))
                       for lbl in ("normal", "3g"))

        # (i) Exp1B attacks with enforcement OFF (no-defense reference).
        load_model(0)
        exp1b_no_defense = {}
        receipt["exp1b_no_defense"] = exp1b_no_defense
        for key, script, script_args, dur in attack_specs("baseline"):
            clear_flows()
            c2_before = read_c2_stats()
            sess = session("exp1b_no_defense_%s" % key, agents=[(script, script_args)],
                           probe=True, probe_source=SRC_NORMAL, duration=dur)
            c2_after = read_c2_stats()
            exp1b_no_defense[key] = make_attack_entry(sess, Path(script).stem, c2_before, c2_after)

        # (j) Exp1B attacks with enforcement ON (vanilla baseline).
        load_model(1)
        exp1b_baseline = {}
        receipt["exp1b_vanilla_baseline"] = exp1b_baseline
        for key, script, script_args, dur in attack_specs("baseline"):
            clear_flows()
            c2_before = read_c2_stats()
            sess = session("exp1b_vanilla_%s" % key, agents=[(script, script_args)],
                           probe=True, probe_source=SRC_NORMAL, duration=dur)
            c2_after = read_c2_stats()
            exp1b_baseline[key] = make_attack_entry(sess, Path(script).stem, c2_before, c2_after)

        # (k) Exp1C evasive attacks, enforcement still ON.
        exp1c = {}
        receipt["exp1c_evasive"] = exp1c
        for key, script, script_args, dur in attack_specs("evasive"):
            clear_flows()
            c2_before = read_c2_stats()
            sess = session("exp1c_evasive_%s" % key, agents=[(script, script_args)],
                           probe=True, probe_source=SRC_NORMAL, duration=dur)
            c2_after = read_c2_stats()
            entry = make_attack_entry(sess, Path(script).stem, c2_before, c2_after)
            entry["asr"] = compute_asr(key, entry)
            f1 = compute_f1(entry, clean_fp, clean_tn)
            entry["f1"] = f1
            entry["precision"] = f1["precision"]
            entry["recall"] = f1["recall"]
            exp1c[key] = entry

        # (l) Exp1D combined LRU eviction pressure, enforcement ON.
        clear_flows()
        c2_before = read_c2_stats()
        eviction_sess = session(
            "exp1d_eviction",
            agents=[
                ("attack_engine/attack_tls_c2.py", tls_c2_args("baseline", DUR_TLS_C2)),
                ("attack_engine/attack_slowloris.py", slowloris_args("baseline", DUR_SLOWLORIS)),
                ("attack_engine/attack_lru_eviction.py", eviction_args(DUR_SLOWLORIS)),
            ],
            probe=True, probe_source=SRC_NORMAL, duration=DUR_SLOWLORIS,
        )
        c2_after = read_c2_stats()
        eviction_dump = _as_dict(eviction_sess.get("dump_stats"))
        evictions_total = _as_int(eviction_dump.get("flows_total", 0))
        evictions_v1 = _as_int(eviction_dump.get("flows_verdict1", 0))
        valid_delta, total_delta = c2_delta(c2_before, c2_after)
        detection_by_port = {}
        for port_key, bucket in _as_dict(eviction_dump.get("by_dst_port")).items():
            bucket_d = _as_dict(bucket)
            detection_by_port[str(port_key)] = _rate(bucket_d.get("verdict1", 0), bucket_d.get("total", 0))
        exp1d_entry = {
            "agents": eviction_sess.get("agents"),
            "agent": session_agent(eviction_sess, "attack_lru_eviction"),
            "eviction": session_agent(eviction_sess, "attack_lru_eviction"),
            "eviction_agent": session_agent(eviction_sess, "attack_lru_eviction"),
            "probe": eviction_sess.get("probe"),
            "dump_csv": eviction_sess.get("dump_csv"),
            "dump_error": eviction_sess.get("dump_error"),
            "dump_stats": eviction_dump,
            "flows_total": evictions_total,
            "flows_verdict1": evictions_v1,
            "flows_verdict0": _as_int(eviction_dump.get("flows_verdict0", evictions_total - evictions_v1)),
            "by_dst_port": eviction_dump.get("by_dst_port", {}),
            "detection_by_dst_port": detection_by_port,
            "flow_detection_rate": _rate(evictions_v1, evictions_total),
            "stats_before": eviction_sess.get("stats_before"),
            "stats_after": eviction_sess.get("stats_after"),
            "stats_delta": eviction_sess.get("stats_delta"),
            "agent_rc": eviction_sess.get("agent_rc"),
            "stderr_tail": eviction_sess.get("stderr_tail"),
            "c2_before": c2_before,
            "c2_after": c2_after,
            "c2_valid_delta": valid_delta,
            "c2_total_delta": total_delta,
        }
        add_probe_impacts(exp1d_entry, eviction_sess.get("probe"))
        receipt["exp1d_eviction"] = exp1d_entry

        # (m) Exp1E bench (host namespace; loader bench arg contract).
        bench_entry = run_bench(attach_info.get("processed_insns_attach"))
        receipt["exp1e_bench"] = bench_entry
        if bench_entry.get("vanilla_rc") != 0 or bench_entry.get("noop_rc") != 0:
            raise RuntimeError("loader bench failed vanilla_rc=%s noop_rc=%s"
                               % (bench_entry.get("vanilla_rc"), bench_entry.get("noop_rc")))

        receipt["status"] = "success"
    except BaseException as exc:  # recorded, receipt still written below
        error = exc
        receipt["status"] = "failed"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        recorded_testbed_pids = read_recorded_testbed_pids()
        receipt["teardown_verification"] = run_teardown_and_verify(recorded_testbed_pids)
        try:
            write_receipts(receipt)
        except Exception as write_exc:
            if error is None:
                error = write_exc
                receipt["status"] = "failed"
                receipt["error"] = "%s: %s" % (type(write_exc).__name__, write_exc)
            print("run_rq1_collapse: failed to write receipts: %s" % write_exc, file=sys.stderr)
            try:
                RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
                with open(RECEIPT_JSON, "w", encoding="utf-8") as fh:
                    json.dump(receipt, fh, indent=2, sort_keys=True)
                    fh.write("\n")
            except Exception:
                pass

    if error is not None:
        raise error
    print("run_rq1_collapse: receipts written to %s and %s" % (RECEIPT_JSON, RECEIPT_TXT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
