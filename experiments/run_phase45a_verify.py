#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 4.5A live verification orchestrator.

Tests (each attaches the OG stack fresh and detaches afterwards):
  4.5A-1  Real-PCAP replay via tcpreplay from og_att (observe mode,
          victim 0.0.0.0 wildcard per the Phase 4.5A loader spec).
  4.5A-2  CMS admission behaviour with and without periodic
          og-rotate-cms rotation under an hping3 SYN flood.
  4.5A-3  IPv4 fragmentation policy 0 vs 2 under nmap -f.
  4.5A-4  Chaos netem profiles on veth_att plus LAN asymmetric-drop
          percentage (--lan-drop-pct) under benign traffic.

Admission/enforce resolution for Test 2 (read from
data_plane/orthoguard_tier1.bpf.c, Step B flow-creation gate): when
admission_threshold > 1 and the packet is a TCP SYN without ACK and
no flow exists yet, the CMS estimate is checked and, below threshold,
admission_syn_filtered is incremented and the packet passes WITHOUT
creating a flow. There is no enforce_mode check on that path, so the
admission gate is exercised in observe mode (enforce=0) exactly as in
enforce mode. Test 2 therefore uses enforce=0, bidir=0, the default
victim IP and admission=2 (loader --admission sets admission_threshold;
the gate applies only when threshold > 1, and filters SYNs whose CMS
estimate is below threshold).

Helpers (run/loader/og_loader alias, og_attach/og_set_config/
og_detach, og_stats/stats_delta/og_dump/read_dump_rows/dump_counts,
session_agents, benign_args, ensure_bpffs_host, median_iqr,
parse_json_lastline) are copy-adapted from
experiments/run_phase4b_rq2.py; this module does not import that file.
Benign metric keys are the actual keys emitted by
attack_engine/benign_traffic.py: flows_attempted, flows_completed,
http_200, errors, median_latency_ms, p95_latency_ms,
latency_sample_count.

Failure policy: setup and attach failures are fatal (status=error in
the receipt, teardown still runs in finally, receipts are still
written, then the error is raised). Per-test anomalies that the spec
marks graceful (missing pcap, missing nmap binary, tcpreplay/hping3
exit codes) are recorded in the receipt and collection continues.

Receipts: docs/receipts/phase4.5a-verify.json and
docs/receipts/phase4.5a-summary.txt.
"""

import csv
import hashlib
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PIN_DIR = "/sys/fs/bpf/og_phase1"
WORK = Path("/tmp/og_phase45a")
DATASETS = REPO / "datasets" / "real_pcaps"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
CHAOS_SCRIPT = REPO / "testbed" / "chaos_profiles.sh"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase4.5a-verify.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase4.5a-summary.txt"

VICTIM_IP = "10.10.2.2"
SRC_NORMAL = "10.10.1.2"
SEED = "42"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

DUR_BENIGN = 15
HPING_DURATION_S = 10
ROTATE_INTERVAL_S = 2.0
TCPREPLAY_TIMEOUT_S = 300
NMAP_TIMEOUT_S = 120

PCAP_FILES = [
    "real_benign_smallflows.pcap",
    "real_benign_ctu_normal.pcap",
    "real_malware_ctu_botnet.pcap",
]
ADMISSION_KEYS = [
    "admission_syn_filtered", "flow_creates", "suspect_promotions",
]
CHAOS_PROFILES = ["gilbert_burst", "ecmp_reorder", "severe_chaos"]

# Copy-adapted from run_phase4b_rq2.py OG_STATS_KEYS, with the three
# Phase 4.5A og-stats keys appended (ipv4_frag_pkts /
# ipv4_frag_dropped / lan_reply_dropped_asym).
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


def _as_int(v, default=0):
    try:
        return int(float(v))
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


def benign_args(duration, concurrency, source_ip):
    return ["--target", VICTIM_IP, "--duration", "%g" % float(duration),
            "--concurrency", str(int(concurrency)),
            "--source-ip", source_ip, "--seed", SEED]


def benign_summary(agent):
    """Actual benign_traffic.py result keys (see module docstring)."""
    a = _as_dict(agent)
    attempted = a.get("flows_attempted")
    return {
        "flows_attempted": attempted,
        "flows_completed": a.get("flows_completed"),
        "http_200": a.get("http_200"),
        "errors": a.get("errors"),
        "median_latency_ms": a.get("median_latency_ms"),
        "p95_latency_ms": a.get("p95_latency_ms"),
        "latency_sample_count": a.get("latency_sample_count"),
        "completion_rate": (
            _rate(a.get("flows_completed", 0), attempted)
            if attempted is not None else None),
    }


# Copy-adapted from run_phase4b_rq2.py SET_CONFIG_FLAGS, extended with
# the Phase 4.5A og-set-config flags (--frag-policy / --lan-drop-pct /
# --victim-ip). og_set_config only emits flags whose kwarg is present
# and not None.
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
              tier1_model=None, tier2_model=None):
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
    if tier1_model:
        args += ["--tier1-model", str(tier1_model)]
    if tier2_model:
        args += ["--tier2-model", str(tier2_model)]
    return og_loader(*args, timeout=180)


def og_detach():
    return og_loader("og-detach", WAN_IF, LAN_IF, PIN_DIR, timeout=60)


def _stats_snapshot():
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
    return _stats_snapshot()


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


def sha256_prefix8_and_size(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return (digest.hexdigest()[:8], int(size))


def _check_stats(snap, label):
    if "_rc" in _as_dict(snap):
        raise RuntimeError("og-stats snapshot failed label=%s: %s"
                           % (label, str(snap)[:1000]))
    return snap


def _attach_and_record(state, entry, label, **kwargs):
    res = og_attach(**kwargs)
    try:
        parsed = parse_json_lastline(res.stdout)
    except ValueError as exc:
        parsed = {"_parse_error": str(exc),
                  "_stdout_tail": _tail(res.stdout, 1000)}
    info = {"label": label, "rc": int(res.returncode),
            "parsed": parsed, "stderr_tail": _tail(res.stderr),
            "kwargs": {k: str(v) for k, v in sorted(kwargs.items())}}
    entry["attach"] = info
    if res.returncode != 0:
        raise RuntimeError("og-attach (%s) failed rc=%d: %s"
                           % (label, res.returncode,
                              (res.stderr or "")[-2000:]))
    state["attached"] = "og"
    return info


def _record_detach(state, entry):
    try:
        res = og_detach()
    except Exception as exc:  # recorded, finally-block retries detach
        entry["detach_error"] = "%s: %s" % (type(exc).__name__, exc)
        return
    entry["detach_rc"] = int(res.returncode)
    entry["detach_stderr_tail"] = _tail(res.stderr)
    if res.returncode == 0:
        state["attached"] = None


def _tool_version(name):
    path = shutil.which(name)
    if not path:
        return {"path": None, "version": None}
    attempts = [["--version"]]
    if name == "hping3":
        attempts.append(["-v"])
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


def run_hping(duration_s=HPING_DURATION_S):
    """hping3 SYN flood from og_att, SIGTERM'd to its process group."""
    cmd = ["ip", "netns", "exec", "og_att", "hping3", "-S",
           "--rand-source", "-i", "u200", "-p", "8080", "-c", "100000",
           VICTIM_IP]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    time.sleep(float(duration_s))
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        _out, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            _out, err = proc.communicate(timeout=10)
        except Exception:
            err = "timeout-expired; killed"
    return {"rc": proc.returncode, "stderr_tail": _tail(err),
            "requested_duration_s": float(duration_s)}


def run_chaos(args, timeout=60):
    cap = run_capture(["bash", str(CHAOS_SCRIPT)]
                      + [str(a) for a in args], timeout=timeout)
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"]),
            "stderr_tail": _tail(cap["stderr"])}


def benign_session(label):
    sess = session_agents(
        [("benign", "attack_engine/benign_traffic.py",
          benign_args(DUR_BENIGN, 4, SRC_NORMAL))], DUR_BENIGN)
    return {"agent": sess["agents"].get("benign"),
            "agent_rc": sess["agent_rc"].get("benign"),
            "stderr_tail": sess["stderr_tail"].get("benign"),
            "benign": benign_summary(sess["agents"].get("benign")),
            "label": label}


def asym_fields(delta):
    dropped = int(delta.get("lan_reply_dropped_asym", 0))
    updates = int(delta.get("lan_reply_updates", 0))
    return {"lan_dropped_delta": dropped,
            "lan_updates_delta": updates,
            "asym_frac": _rate(dropped, dropped + updates)}


def main():
    receipt = {
        "phase": "phase4.5a",
        "environment": {"uname": "", "python_executable": VENV_PY,
                        "disclaimer": RULE9_DISCLAIMER},
        "status": "success",
        "tools": {},
        "test1_pcap_replay": [],
        "test2_cms_rotation": {},
        "test3_frag": [],
        "test4_chaos_asym": {"baseline": {}, "profiles": []},
    }
    state = {"attached": None}
    error = None
    try:
        uname_res = run(["uname", "-a"], timeout=30)
        receipt["environment"]["uname"] = (uname_res.stdout or "").strip()
        WORK.mkdir(parents=True, exist_ok=True)
        for required in [LOADER, TIER1_OBJ, TIER2_OBJ, LAN_OBJ,
                         SETUP_SCRIPT, TEARDOWN_SCRIPT, CHAOS_SCRIPT]:
            if not Path(required).exists():
                raise RuntimeError("preflight missing file: %s" % required)
        receipt["tools"] = {
            name: _tool_version(name)
            for name in ("tcpreplay", "hping3", "nmap")}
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

        # ---- Test 4.5A-1: real-PCAP replay --------------------------
        test1 = receipt["test1_pcap_replay"]
        entry1 = {"attach": {}}
        receipt["test1_attach"] = entry1["attach"]
        _attach_and_record(state, entry1, "test1",
                           enforce=0, bidir=0, victim_ip="0.0.0.0",
                           admission=1, min_pkts=5)
        receipt["test1_attach"] = entry1.get("attach")
        for filename in PCAP_FILES:
            path = DATASETS / filename
            if not path.is_file() or path.stat().st_size == 0:
                test1.append({"file": filename, "present": False,
                              "size": 0, "pass": False})
                continue
            prefix8, size = sha256_prefix8_and_size(path)
            rec = {"file": filename, "present": True, "size": int(size),
                   "sha256_prefix8": prefix8}
            test1.append(rec)
            og_clear_state()
            before = _check_stats(og_stats(), "test1:%s:before" % filename)
            cap = run_capture(
                ["ip", "netns", "exec", "og_att", "tcpreplay",
                 "--intf1=veth_att", "--mbps=50", "--limit=15000",
                 str(path)], timeout=TCPREPLAY_TIMEOUT_S)
            rec["tcpreplay_rc"] = cap["rc"]
            rec["tcpreplay_timeout"] = cap["timeout"]
            rec["tcpreplay_stdout_tail"] = _tail(cap["stdout"])
            rec["tcpreplay_stderr_tail"] = _tail(cap["stderr"])
            after = _check_stats(og_stats(), "test1:%s:after" % filename)
            delta = stats_delta(before, after, OG_STATS_KEYS)
            rec["rx_pkts_delta"] = int(delta.get("rx_pkts", 0))
            rec["flow_creates_delta"] = int(delta.get("flow_creates", 0))
            rec["bypass_delta"] = int(delta.get("bypass_pkts", 0))
            rec["stats_delta"] = delta
            stem = filename[:-5] if filename.endswith(".pcap") else filename
            dump_path = WORK / ("phase45a_test1_%s.csv" % stem)
            dres = og_dump("combined", dump_path)
            rec["dump_rc"] = int(dres.returncode)
            rec["dump_error"] = (_tail(dres.stderr)
                                 if dres.returncode != 0 else None)
            rows = read_dump_rows(dump_path) if dres.returncode == 0 else []
            counts = dump_counts(rows)
            rec["dump_total"] = int(counts.get("total", 0))
            rec["dump_verdicts"] = int(counts.get("verdict1", 0))
            rec["pass"] = bool(rec["rx_pkts_delta"] > 0
                               and rec["flow_creates_delta"] > 0
                               and rec["dump_total"] > 0)
        _record_detach(state, entry1)
        receipt["test1_detach_rc"] = entry1.get("detach_rc")

        # ---- Test 4.5A-2: CMS rotation ------------------------------
        # Admission acts at flow creation regardless of enforce_mode
        # (see module docstring), so observe mode exercises it.
        test2 = receipt["test2_cms_rotation"]
        _attach_and_record(state, test2, "test2",
                           enforce=0, bidir=0, victim_ip=VICTIM_IP,
                           admission=2, min_pkts=5)
        # Run A: no rotation.
        og_clear_state()
        before_a = _check_stats(og_stats(), "test2:A:before")
        start_a = time.monotonic()
        hping_a = run_hping(HPING_DURATION_S)
        elapsed_a = time.monotonic() - start_a
        after_a = _check_stats(og_stats(), "test2:A:after")
        delta_a = stats_delta(before_a, after_a, OG_STATS_KEYS)
        test2["run_a"] = {
            "duration_s": float(elapsed_a), "hping": hping_a,
            "stats_delta_subset": {k: int(delta_a.get(k, 0))
                                   for k in ADMISSION_KEYS},
            "stats_delta": delta_a,
            "pass_no_rotation": bool(
                int(delta_a.get("admission_syn_filtered", 0)) > 0),
        }
        # Run B: og-rotate-cms every ROTATE_INTERVAL_S in a thread.
        og_clear_state()
        before_b = _check_stats(og_stats(), "test2:B:before")
        rotations = []
        rotate_errors = []
        stop_event = threading.Event()

        def rotator():
            while not stop_event.wait(ROTATE_INTERVAL_S):
                try:
                    rres = og_loader("og-rotate-cms", PIN_DIR, timeout=30)
                except Exception as exc:
                    rotate_errors.append("%s: %s"
                                         % (type(exc).__name__, exc))
                    continue
                if rres.returncode != 0:
                    rotate_errors.append(_tail(rres.stderr))
                    continue
                try:
                    rotations.append(parse_json_lastline(rres.stdout))
                except ValueError as exc:
                    rotate_errors.append(str(exc))

        rot_thread = threading.Thread(target=rotator, daemon=True)
        rot_thread.start()
        start_b = time.monotonic()
        hping_b = run_hping(HPING_DURATION_S)
        elapsed_b = time.monotonic() - start_b
        stop_event.set()
        rot_thread.join(timeout=10)
        after_b = _check_stats(og_stats(), "test2:B:after")
        delta_b = stats_delta(before_b, after_b, OG_STATS_KEYS)
        test2["run_b"] = {
            "duration_s": float(elapsed_b), "hping": hping_b,
            "stats_delta_subset": {k: int(delta_b.get(k, 0))
                                   for k in ADMISSION_KEYS},
            "stats_delta": delta_b,
            "rotations": rotations,
            "rotations_done": int(len(rotations)),
            "rotate_errors": rotate_errors,
            "rotator_thread_alive": bool(rot_thread.is_alive()),
        }
        test2["pass_rotating"] = bool(
            test2["run_b"]["rotations_done"] >= 4
            and int(delta_b.get("admission_syn_filtered", 0)) > 0)
        _record_detach(state, test2)

        # ---- Test 4.5A-3: fragmentation policy ----------------------
        test3 = receipt["test3_frag"]
        entry3 = {}
        _attach_and_record(state, entry3, "test3",
                           enforce=0, bidir=0, victim_ip=VICTIM_IP,
                           admission=1, min_pkts=5)
        receipt["test3_attach"] = entry3.get("attach")
        for policy in (0, 2):
            rec = {"frag_policy": int(policy)}
            test3.append(rec)
            og_set_config(frag_policy=int(policy))
            og_clear_state()
            before = _check_stats(og_stats(), "test3:p%d:before" % policy)
            if shutil.which("nmap") is None:
                rec["error"] = "nmap binary not found in PATH"
                rec["pass"] = False
                continue
            cap = run_capture(
                ["ip", "netns", "exec", "og_att", "nmap", "-sS", "-f",
                 "-p", "8080,8443,9443,22,80", "--max-retries", "1",
                 "-T4", VICTIM_IP], timeout=NMAP_TIMEOUT_S)
            rec["nmap_rc"] = cap["rc"]
            rec["nmap_timeout"] = cap["timeout"]
            rec["nmap_stdout_tail"] = _tail(cap["stdout"])
            rec["nmap_stderr_tail"] = _tail(cap["stderr"])
            done_lines = [ln for ln in cap["stdout"].splitlines()
                          if "Nmap done" in ln]
            rec["nmap_done_line"] = done_lines[-1] if done_lines else None
            after = _check_stats(og_stats(), "test3:p%d:after" % policy)
            delta = stats_delta(before, after, OG_STATS_KEYS)
            frag_pkts = int(delta.get("ipv4_frag_pkts", 0))
            frag_dropped = int(delta.get("ipv4_frag_dropped", 0))
            rec["ipv4_frag_pkts_delta"] = frag_pkts
            rec["ipv4_frag_dropped_delta"] = frag_dropped
            rec["stats_delta"] = delta
            if policy == 0:
                rec["pass"] = bool(frag_pkts > 0 and frag_dropped == 0)
            else:
                rec["pass"] = bool(frag_pkts > 0
                                   and frag_dropped == frag_pkts)
        _record_detach(state, entry3)
        receipt["test3_detach_rc"] = entry3.get("detach_rc")

        # ---- Test 4.5A-4: chaos profiles + asymmetric LAN drop ------
        test4 = receipt["test4_chaos_asym"]
        test4["clean_before"] = run_chaos(["clear"])
        _attach_and_record(state, test4, "test4",
                           enforce=0, bidir=0, victim_ip=VICTIM_IP,
                           lan_drop_pct=0, admission=1, min_pkts=5)
        og_clear_state()
        before = _check_stats(og_stats(), "test4:baseline:before")
        sess = benign_session("baseline")
        after = _check_stats(og_stats(), "test4:baseline:after")
        delta = stats_delta(before, after, OG_STATS_KEYS)
        baseline = {"session": sess, "stats_delta": delta}
        baseline.update(asym_fields(delta))
        baseline["pass_asym_zero"] = bool(
            baseline["lan_dropped_delta"] == 0)
        test4["baseline"] = baseline
        for profile in CHAOS_PROFILES:
            apply_res = run_chaos(["apply", profile])
            og_set_config(lan_drop_pct=25)
            og_clear_state()
            before = _check_stats(og_stats(), "test4:%s:before" % profile)
            sess = benign_session(profile)
            after = _check_stats(og_stats(), "test4:%s:after" % profile)
            delta = stats_delta(before, after, OG_STATS_KEYS)
            status_res = run_chaos(["status"])
            rec = {
                "profile": profile,
                "qdisc_apply_rc": apply_res["rc"],
                "qdisc_apply_tail": apply_res["stdout_tail"],
                "qdisc_apply_stderr_tail": apply_res["stderr_tail"],
                "qdisc_status_rc": status_res["rc"],
                "qdisc_status_tail": status_res["stdout_tail"],
                "qdisc_status_stderr_tail": status_res["stderr_tail"],
                "session": sess,
                "stats_delta": delta,
            }
            rec.update(asym_fields(delta))
            rec["pass_asym"] = bool(rec["lan_dropped_delta"] > 0)
            test4["profiles"].append(rec)
        test4["final_clear"] = run_chaos(["clear"])
        _record_detach(state, test4)
    except Exception as exc:
        error = exc
        receipt["status"] = "error"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            if state.get("attached") == "og":
                og_detach()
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
        }
        RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
        with open(RECEIPT_JSON, "w", encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
            fh.write("\n")
        with open(RECEIPT_TXT, "w", encoding="utf-8") as fh:
            fh.write(render_summary(receipt))
        print("run_phase45a_verify: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT))
    if error is not None:
        raise error
    return 0


def render_summary(r):
    L = []
    L.append("OrthoGuard-XDP Phase 4.5A summary")
    L.append("phase = phase4.5a")
    L.append("status = %s" % r.get("status"))
    if r.get("error"):
        L.append("error = %s" % r.get("error"))
    L.append("")
    L.append("== Environment ==")
    env = _as_dict(r.get("environment"))
    L.append("  uname = %s" % env.get("uname", ""))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  bpffs = %s" % _fmt(r.get("bpffs")))
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("")
    L.append("== Tools ==")
    tools = _as_dict(r.get("tools"))
    for name in ("tcpreplay", "hping3", "nmap"):
        blk = _as_dict(tools.get(name))
        L.append("  %s path=%s version=%s"
                 % (name, _fmt(blk.get("path")), _fmt(blk.get("version"))))
    L.append("")
    L.append("== Test 4.5A-1 PCAP replay ==")
    L.append("  attach = %s" % _fmt(r.get("test1_attach")))
    test1 = r.get("test1_pcap_replay")
    if isinstance(test1, list):
        for rec in test1:
            rec = _as_dict(rec)
            L.append(
                "  %s present=%s size=%s sha256_prefix8=%s "
                "tcpreplay_rc=%s rx_delta=%s flow_creates_delta=%s "
                "bypass_delta=%s dump_total=%s dump_verdicts=%s pass=%s"
                % (rec.get("file"), _fmt(rec.get("present")),
                   _fmt(rec.get("size")), _fmt(rec.get("sha256_prefix8")),
                   _fmt(rec.get("tcpreplay_rc")),
                   _fmt(rec.get("rx_pkts_delta")),
                   _fmt(rec.get("flow_creates_delta")),
                   _fmt(rec.get("bypass_delta")),
                   _fmt(rec.get("dump_total")),
                   _fmt(rec.get("dump_verdicts")),
                   _fmt(rec.get("pass"))))
    L.append("")
    L.append("== Test 4.5A-2 CMS rotation ==")
    test2 = _as_dict(r.get("test2_cms_rotation"))
    if test2:
        L.append("  attach = %s" % _fmt(test2.get("attach")))
        for run_name in ("run_a", "run_b"):
            blk = _as_dict(test2.get(run_name))
            sub = _as_dict(blk.get("stats_delta_subset"))
            L.append(
                "  %s duration_s=%s admission_syn_filtered=%s "
                "flow_creates=%s suspect_promotions=%s hping_rc=%s"
                % (run_name, _fmt(blk.get("duration_s")),
                   _fmt(sub.get("admission_syn_filtered")),
                   _fmt(sub.get("flow_creates")),
                   _fmt(sub.get("suspect_promotions")),
                   _fmt(_as_dict(blk.get("hping")).get("rc"))))
        run_b = _as_dict(test2.get("run_b"))
        L.append("  run_b rotations_done=%s pass_rotating=%s "
                 "rotate_errors=%s"
                 % (_fmt(run_b.get("rotations_done")),
                    _fmt(test2.get("pass_rotating")),
                    _fmt(run_b.get("rotate_errors"))))
    L.append("")
    L.append("== Test 4.5A-3 fragmentation policy ==")
    L.append("  attach = %s" % _fmt(r.get("test3_attach")))
    test3 = r.get("test3_frag")
    if isinstance(test3, list):
        for rec in test3:
            rec = _as_dict(rec)
            L.append(
                "  frag_policy=%s ipv4_frag_pkts=%s ipv4_frag_dropped=%s "
                "nmap_rc=%s pass=%s error=%s"
                % (_fmt(rec.get("frag_policy")),
                   _fmt(rec.get("ipv4_frag_pkts_delta")),
                   _fmt(rec.get("ipv4_frag_dropped_delta")),
                   _fmt(rec.get("nmap_rc")), _fmt(rec.get("pass")),
                   _fmt(rec.get("error"))))
    L.append("")
    L.append("== Test 4.5A-4 chaos profiles + asymmetric LAN drop ==")
    test4 = _as_dict(r.get("test4_chaos_asym"))
    base = _as_dict(test4.get("baseline"))
    if base:
        ben = _as_dict(_as_dict(base.get("session")).get("benign"))
        L.append(
            "  baseline(asym-zero) lan_dropped=%s lan_updates=%s "
            "asym_frac=%s flows_completed=%s flows_attempted=%s "
            "p95_latency_ms=%s pass_asym_zero=%s"
            % (_fmt(base.get("lan_dropped_delta")),
               _fmt(base.get("lan_updates_delta")),
               _fmt(base.get("asym_frac")),
               _fmt(ben.get("flows_completed")),
               _fmt(ben.get("flows_attempted")),
               _fmt(ben.get("p95_latency_ms")),
               _fmt(base.get("pass_asym_zero"))))
    profiles = test4.get("profiles")
    if isinstance(profiles, list):
        for rec in profiles:
            rec = _as_dict(rec)
            ben = _as_dict(_as_dict(rec.get("session")).get("benign"))
            L.append(
                "  %s lan_dropped=%s lan_updates=%s asym_frac=%s "
                "flows_completed=%s flows_attempted=%s "
                "completion_rate=%s p95_latency_ms=%s pass_asym=%s "
                "qdisc_apply_rc=%s"
                % (rec.get("profile"), _fmt(rec.get("lan_dropped_delta")),
                   _fmt(rec.get("lan_updates_delta")),
                   _fmt(rec.get("asym_frac")),
                   _fmt(ben.get("flows_completed")),
                   _fmt(ben.get("flows_attempted")),
                   _fmt(ben.get("completion_rate")),
                   _fmt(ben.get("p95_latency_ms")),
                   _fmt(rec.get("pass_asym")),
                   _fmt(rec.get("qdisc_apply_rc"))))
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
    L.append("  Test1 pass (per file): tcpreplay_rc recorded; pass iff "
             "rx_pkts_delta>0 and flow_creates_delta>0 and dump_total>0 "
             "(combined og-dump-flows). Missing/empty pcap: present=false, "
             "pass=false, replay skipped.")
    L.append("  Test2 admission: tier1 Step-B CMS gate applies at flow "
             "creation (TCP SYN, no ACK) regardless of enforce_mode, so "
             "enforce=0 exercises admission_syn_filtered. Run A: no "
             "rotation, ~10s hping3. Run B: og-rotate-cms every 2s in a "
             "background thread. pass_rotating iff rotations_done>=4 and "
             "run-B admission_syn_filtered delta>0.")
    L.append("  Test3 pass: policy 0 iff ipv4_frag_pkts delta>0 and "
             "ipv4_frag_dropped delta==0; policy 2 iff frag delta>0 and "
             "dropped delta==frag delta (nmap -sS -f from og_att).")
    L.append("  Test4 asym_frac = lan_reply_dropped_asym delta / "
             "(lan_reply_dropped_asym delta + lan_reply_updates delta); "
             "baseline uses --lan-drop-pct 0 (expect dropped==0), chaos "
             "profiles use --lan-drop-pct 25 (expect dropped>0, "
             "pass_asym). Benign fields are the actual "
             "benign_traffic.py keys flows_completed/flows_attempted/"
             "http_200/p95_latency_ms.")
    L.append("  Timing scope: durations are wall-clock sleeps on the "
             "WSL2 testbed; no bare-metal/native-XDP inference is made.")
    L.append("  %s" % RULE9_DISCLAIMER)
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())