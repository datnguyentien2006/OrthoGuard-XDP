#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 5 PCAP-track orchestrator (single-file runner).

Replays three real PCAPs into the WSL2 testbed under an observing
multi-horizon ringbuf capture (OG attach enforce=0, bidir=0,
victim 0.0.0.0, admission=1, min_pkts=5, ringbuf=0, then
og-set-config capture_horizons=1 with bidir=0), pools the captured
feat_N rows per class (benign vs infected-host malware), makes a
per-class flow-disjoint temporal split, trains Vanilla / AdvTrain /
OG-Unidir (PCAP-native primary model) plus OG-Bidir as a
parity-support extra on the fit pool, calibrates both OG trainers
on the calibration pool at alpha_fpr=0.05, runs the Phase 4.5B
Python-vs-C parity gate as a subprocess on the test pool, and
evaluates every model on the test pool with flow-grouped primary
metrics.

Helpers (run/loader/og_loader alias, parse_json_lastline, og_attach
with wildcard kwargs, og_set_config, og_detach, og_clear_state,
_check_stats, og_stats, setup/teardown + leftover-verify in finally)
are copy-adapted from experiments/run_phase45a_verify.py. The
ringbuf capture lifecycle (consumer subprocess + og-clear-state per
session) and the heldout18 writer pattern are copy-adapted from
experiments/run_phase4b_rq2.py capture_session, generalized with an
external tcpreplay runner (run_netns_cmd pattern) so a PCAP replay,
not a Python agent, supplies the traffic. Capture CSV columns are
the loader feat_N columns plus expert_id and the 5-tuple fields
src_ip/src_port/dst_ip/dst_port/proto (rows_to_X fallback:
feature-name columns).

INFECTED_IP below is the single source for the infected host: the
tcpdump host/src/dst filters, the ctu_tcp row filter, and every
receipt/summary mention go through that one constant.

Failure policy: setup, attach, og-clear-state, ringbuf-consumer
(rc!=0 / missing CSV / timeout), train/calibrate, pool/split sanity
and parity failures are fatal (status=error in the receipt,
teardown still runs in finally, receipts are still written, then
the error is raised). Per-PCAP capture anomalies are the exception:
a PCAP whose replay yields 0 capture rows, or whose kept
(infected-host) rows are 0, records an error for that PCAP and
collection continues with the other PCAPs. The run still succeeds
iff at least one benign capture and the malware capture produce
kept rows (and every later fatal gate passes, parity included);
if that minimum is not met the pool/split sanity check raises.

Receipts: docs/receipts/phase5b-pcap-track.json and
docs/receipts/phase5b-pcap-summary.txt. Models and heldout18 are
exported under models/phase5bpcap/.
"""

import csv
import json
import os
import shutil
import signal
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
WORK = Path("/tmp/og_phase5bpcap")
MODELS_DIR = REPO / "models" / "phase5bpcap"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
PARITY_SCRIPT = REPO / "control_plane" / "test_phase45b_trainer.py"
DATASETS = REPO / "datasets" / "real_pcaps"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase5b-pcap-track.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase5b-pcap-summary.txt"

INFECTED_IP = "147.32.84.165"
WAN_IF = "veth_wan"
LAN_IF = "veth_lan"

MIN_PKTS = 5
CAPTURE_DURATION_S = 40
CONSUMER_DURATION_S = 45
TCPDUMP_TIMEOUT_S = 600
TCPREPLAY_TIMEOUT_S = 300
PARITY_TIMEOUT_S = 900
ALPHA_FPR = 0.05
TRAIN_FRACTION = 0.6
FIT_FRACTION = 0.8

# Real PCAP file names follow the Phase 4.5B manifest / reality
# runner: smallFlows and CTU-Normal are benign sources; CTU-TCP is
# the malware source whose rows are then filtered to INFECTED_IP.
PCAP_SPECS = [
    {"label": "smallFlows", "filename": "real_benign_smallflows.pcap",
     "kind": "benign"},
    {"label": "ctu_normal", "filename": "real_benign_ctu_normal.pcap",
     "kind": "benign"},
    {"label": "ctu_tcp", "filename": "real_malware_ctu_tcp.pcap",
     "kind": "malware_source"},
]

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


def _tool_version(name):
    path = shutil.which(name)
    if not path:
        return {"path": None, "version": None}
    attempts = {"tcpreplay": [["--version"]],
                "tcpdump": [["--version"]]}.get(name, [["--version"]])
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


# Copy-adapted from run_phase45a_verify.py SET_CONFIG_FLAGS, kept in
# full so capture_horizons / min_pkts / bidir stay settable here via
# og-set-config after attach (45A/4B pattern).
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
              min_pkts=5, ringbuf=0, force_t2=0, capture_horizons=None,
              tier2_threshold=None, sticky_weight_x10=None,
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
    if capture_horizons is not None:
        args += ["--capture-horizons", str(int(capture_horizons))]
    if tier2_threshold is not None:
        args += ["--tier2-threshold", str(int(tier2_threshold))]
    if sticky_weight_x10 is not None:
        args += ["--sticky-weight-x10", str(int(sticky_weight_x10))]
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


def _check_stats(snap, label):
    if "_rc" in _as_dict(snap):
        raise RuntimeError("og-stats snapshot failed label=%s: %s"
                           % (label, str(snap)[:1000]))
    return snap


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
    group (SIGKILL after a grace communicate). Returns
    {name,label,rc,stdout_tail,stderr_tail,duration_s,timeout,cmd}."""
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
    """Blocking external-tool runner: Popen `ip netns exec og_att
    <cmd>`, wait with timeout, SIGTERM the process group on expiry.
    Used here for the tcpreplay PCAP replay."""
    handle = start_netns_cmd(cmd_list)
    rec = finish_netns_cmd(handle, name, label, timeout=timeout)
    rec["requested_duration_s"] = (None if duration is None
                                    else float(duration))
    rec["stderr_tail"] = _tail(rec["stderr_tail"])
    return rec


def inspect_infected_ip_pcap(path):
    """Host-side infected-IP inspection for one PCAP, run before any
    testbed setup. Counts are tcpdump line counts (the total is the
    `tcpdump -nr <file> -q | wc -l` count, counted in-process here
    instead of through a shell pipe): total, host INFECTED_IP, src
    INFECTED_IP and dst INFECTED_IP; infected_present iff host > 0.
    A missing file records present=False with zero counts (its
    capture session is then skipped)."""
    path = Path(path)
    rec = {"pcap": path.name, "path": str(path),
           "infected_ip": INFECTED_IP, "present": False,
           "total_packets": 0, "host_pkts": 0, "src_pkts": 0,
           "dst_pkts": 0, "infected_present": False}
    if not path.is_file():
        rec["error"] = "missing pcap file"
        return rec
    rec["present"] = True
    try:
        rec["size"] = int(path.stat().st_size)
    except OSError:
        rec["size"] = 0
    filters = (("total_packets", []),
               ("host_pkts", ["host", INFECTED_IP]),
               ("src_pkts", ["src", INFECTED_IP]),
               ("dst_pkts", ["dst", INFECTED_IP]))
    errors = []
    for key, extra in filters:
        cmd = ["tcpdump", "-nr", str(path), "-q"] + list(extra)
        rec[key + "_cmd"] = cmd
        try:
            cap = run_capture(cmd, timeout=TCPDUMP_TIMEOUT_S)
        except OSError as exc:
            rec[key + "_rc"] = None
            rec[key + "_timeout"] = False
            errors.append("%s: %s: %s" % (key, type(exc).__name__, exc))
            continue
        rec[key + "_rc"] = cap["rc"]
        rec[key + "_timeout"] = cap["timeout"]
        if cap["rc"] == 0 and not cap["timeout"]:
            rec[key] = sum(1 for ln in cap["stdout"].splitlines()
                           if ln.strip())
        elif cap["timeout"]:
            errors.append("%s timeout after %ss"
                          % (key, TCPDUMP_TIMEOUT_S))
        else:
            errors.append("%s rc=%s: %s" % (key, cap["rc"],
                                            _tail(cap["stderr"])))
    if errors:
        rec["errors"] = errors
    rec["infected_present"] = bool(int(rec["host_pkts"]) > 0)
    return rec


def rows_to_X(rows):
    """X from feat_N capture columns (fallback: feature-name columns)."""
    X = np.zeros((len(rows), 18), dtype=np.int64)
    expert = np.zeros((len(rows),), dtype=np.int64)
    for i, r in enumerate(rows):
        for j, name in enumerate(ot.FEATURE_NAMES):
            X[i, j] = _as_int(r.get("feat_%d" % j, r.get(name, 0)))
        expert[i] = _as_int(r.get("expert_id", 0))
    return X, expert


def flow_key_of(row):
    """5-tuple flow key from a capture row (4B assemble pattern)."""
    return (str(row.get("src_ip", "")), str(row.get("src_port", "")),
            str(row.get("dst_ip", "")), str(row.get("dst_port", "")),
            str(row.get("proto", "")))


def is_infected_row(row):
    return (str(row.get("src_ip", "")) == INFECTED_IP
            or str(row.get("dst_ip", "")) == INFECTED_IP)


def capture_pcap_session(spec, path):
    """One PCAP capture: og-clear-state, ringbuf consumer
    (CONSUMER_DURATION_S), and a blocking tcpreplay replay from
    og_att at verbatim --pps=2000 --limit=20000 pacing. Consumer
    rc!=0 / missing CSV / timeout and og-clear-state failure are
    fatal (they raise). A replay rc!=0 is recorded, and a session
    yielding 0 rows (or 0 kept infected-host rows for the malware
    source) records an error for this PCAP and returns no kept
    rows instead of raising, so other PCAPs still run.
    Returns (receipt_record, kept_rows)."""
    label = str(spec["label"])
    filename = str(spec["filename"])
    kind = str(spec["kind"])
    path = Path(path)
    og_clear_state()
    cap_csv = WORK / ("cap_pcap_%s.csv" % label)
    replay_cmd = ["ip", "netns", "exec", "og_att", "tcpreplay",
                  "--intf1=veth_att", "--pps=2000", "--limit=20000",
                  str(path)]
    consumer = subprocess.Popen(
        [str(LOADER), "og-read-ringbuf", PIN_DIR,
         "--duration", str(CONSUMER_DURATION_S),
         "--out-csv", str(cap_csv)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    start = time.monotonic()
    try:
        external = run_netns_cmd(
            "tcpreplay", "pcap_replay",
            replay_cmd[4:], duration=CAPTURE_DURATION_S,
            timeout=TCPREPLAY_TIMEOUT_S)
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
            timeout=CONSUMER_DURATION_S + 120)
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
            "og-read-ringbuf consumer timeout for pcap %s: %s"
            % (label, (c_err or "")[-2000:]))
    duration_s = float(time.monotonic() - start)
    if consumer.returncode != 0 or not cap_csv.exists():
        raise RuntimeError(
            "og-read-ringbuf consumer failed for pcap %s rc=%s "
            "cap_exists=%s: %s"
            % (label, consumer.returncode, cap_csv.exists(),
               (consumer_err or "")[-2000:]))
    with open(cap_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    rec = {"label": label, "pcap": filename, "path": str(path),
           "kind": kind, "present": True,
           "cap_csv": str(cap_csv),
           "rows_total": int(len(rows)),
           "replay_cmd": [str(c) for c in replay_cmd],
           "replay_rc": external.get("rc"),
           "replay_timeout": bool(external.get("timeout")),
           "replay_stdout_tail": external.get("stdout_tail"),
           "replay_stderr_tail": external.get("stderr_tail"),
           "replay_duration_s": external.get("duration_s"),
           "consumer": {"rc": int(consumer.returncode),
                        "stdout_tail": (consumer_out or "")[-2000:],
                        "stderr_tail": (consumer_err or "")[-2000:]},
           "duration_s": float(duration_s),
           "error": None, "ok": False}
    if kind == "malware_source":
        kept_raw = [r for r in rows if is_infected_row(r)]
        rec["rows_infected_ip"] = int(len(kept_raw))
        rec["rows_excluded_background"] = int(len(rows) - len(kept_raw))
        label_y, family = 1, "malware_real"
    else:
        kept_raw = list(rows)
        rec["rows_infected_ip"] = int(
            sum(1 for r in rows if is_infected_row(r)))
        rec["rows_excluded_background"] = 0
        label_y, family = 0, "benign_real"
    rec["family"] = family
    rec["label_y"] = int(label_y)
    rec["rows_kept"] = int(len(kept_raw))
    if len(rows) == 0:
        rec["error"] = ("capture produced 0 rows for pcap %s "
                        "(replay_rc=%s)" % (label, external.get("rc")))
        return rec, []
    if len(kept_raw) == 0:
        rec["error"] = ("capture produced 0 kept rows for pcap %s "
                        "(infected-host filter kept 0 of %d rows)"
                        % (label, len(rows)))
        return rec, []
    kept = []
    for r in kept_raw:
        row = dict(r)
        row["label"] = int(label_y)
        row["family"] = family
        row["source_pcap"] = filename
        row["session_label"] = label
        kept.append(row)
    rec["ok"] = True
    return rec, kept


def first_appearance_flow_keys(rows):
    seen = {}
    for r in rows:
        key = flow_key_of(r)
        if key not in seen:
            seen[key] = True
    return list(seen.keys())


def temporal_flow_split(ordered_keys):
    """Per-class temporal split of ordered (first-appearance) flow
    keys: first 60% of flows -> train pool, last 40% -> test pool;
    within train flows, first 80% -> fit pool, last 20% ->
    calibration pool. All three sub-pools are flow-disjoint."""
    keys = list(ordered_keys)
    n_train = int(TRAIN_FRACTION * len(keys))
    train_keys = keys[:n_train]
    test_keys = keys[n_train:]
    n_fit = int(FIT_FRACTION * len(train_keys))
    return {"fit_keys": train_keys[:n_fit],
            "calibration_keys": train_keys[n_fit:],
            "train_keys": train_keys, "test_keys": test_keys}


def rows_for_flow_keys(rows, key_set):
    return [r for r in rows if flow_key_of(r) in key_set]


def split_pools_per_class(pools):
    """pools: {"benign": rows, "malware": rows}. Splits each class
    pool independently with temporal_flow_split, then recombines
    benign-then-malware rows per sub-pool. Returns
    (splits, record) where splits maps fit/calibration/test to the
    combined row lists and record carries flow + row counts per
    split per class."""
    splits = {"fit": [], "calibration": [], "test": []}
    record = {}
    for cls in ("benign", "malware"):
        rows = list(pools.get(cls, []))
        ordered = first_appearance_flow_keys(rows)
        part = temporal_flow_split(ordered)
        fit_set = set(part["fit_keys"])
        cal_set = set(part["calibration_keys"])
        test_set = set(part["test_keys"])
        fit_rows = rows_for_flow_keys(rows, fit_set)
        cal_rows = rows_for_flow_keys(rows, cal_set)
        test_rows = rows_for_flow_keys(rows, test_set)
        splits["fit"].extend(fit_rows)
        splits["calibration"].extend(cal_rows)
        splits["test"].extend(test_rows)
        record[cls] = {
            "flows_total": int(len(ordered)),
            "train_flows": int(len(part["train_keys"])),
            "test_flows": int(len(part["test_keys"])),
            "fit_flows": int(len(part["fit_keys"])),
            "calibration_flows": int(len(part["calibration_keys"])),
            "rows_total": int(len(rows)),
            "rows_train": int(len(fit_rows) + len(cal_rows)),
            "rows_test": int(len(test_rows)),
            "rows_fit": int(len(fit_rows)),
            "rows_calibration": int(len(cal_rows)),
        }
    return splits, record


def pool_to_arrays(rows):
    """(X18, y, expert_ids, families, flow_keys) for a row pool."""
    X, expert = rows_to_X(rows)
    y = np.array([_as_int(r.get("label", 0)) for r in rows],
                 dtype=np.int64)
    families = [str(r.get("family", "")) for r in rows]
    flow_keys = [flow_key_of(r) for r in rows]
    return X, y, expert, families, flow_keys


def write_heldout18(path, rows):
    """Heldout18 writer (4B pattern): FEATURE_NAMES + expert_id +
    label + family + 5-tuple columns, values from the feat_N
    capture columns (fallback: feature-name columns)."""
    header = (list(ot.FEATURE_NAMES)
              + ["expert_id", "label", "family", "src_ip", "dst_ip",
                 "src_port", "dst_port", "proto"])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        for r in rows:
            feat_vals = [r.get("feat_%d" % j, r.get(nm, "0"))
                         for j, nm in enumerate(ot.FEATURE_NAMES)]
            w.writerow(feat_vals
                       + [r.get("expert_id", "0"), r.get("label", 0),
                          r.get("family", ""), r.get("src_ip", ""),
                          r.get("dst_ip", ""), r.get("src_port", ""),
                          r.get("dst_port", ""), r.get("proto", "")])
    return header


def calibration_entry(trainer, calib):
    """Slim calibration dict from the trainer calibration_ keys
    (4B pattern); the full calibration_ (incl. candidate sweeps)
    is stored in receipt models.*.calibration."""
    src = _as_dict(trainer.calibration_) or _as_dict(calib)
    return {
        "min_pkts_to_eval": _as_int(src.get(
            "min_pkts_to_eval", getattr(trainer, "min_pkts_to_eval_", 4))),
        "tier2_vote_threshold": _as_int(src.get(
            "tier2_vote_threshold", getattr(trainer, "tier2_threshold_", 0))),
        "sticky_weight_x10": _as_int(src.get("sticky_weight_x10", 20)),
        "tier1_p_ben": _as_float(src.get("tier1_p_ben", 0.0)),
        "tier1_p_atk": _as_float(src.get("tier1_p_atk", 0.0)),
        "feasible_tier1": bool(src.get("feasible_tier1", False)),
        "feasible_tier2": bool(src.get("feasible_tier2", False)),
    }


def zero_bidir_features(X):
    Xz = np.asarray(X, dtype=np.int64).copy()
    if Xz.size:
        Xz[:, 15] = 0
        Xz[:, 16] = 0
        Xz[:, 17] = 0
    return Xz


def metrics_from_counts(tp, fp, tn, fn):
    mets = ot.precision_recall_f1_mcc(int(tp), int(fp), int(tn), int(fn))
    out = {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
           "precision": float(mets["precision"]),
           "recall": float(mets["recall"]), "f1": float(mets["f1"]),
           "mcc": float(mets["mcc"]),
           "clean_fpr": float(_rate(fp, int(fp) + int(tn))),
           "malware_detection": float(mets["recall"])}
    return out


def confusion_from_preds(y_true, y_pred):
    tp = fp = tn = fn = 0
    for yt, yp in zip(y_true, y_pred):
        if int(yp) == 1 and int(yt) == 1:
            tp += 1
        elif int(yp) == 1 and int(yt) == 0:
            fp += 1
        elif int(yp) == 0 and int(yt) == 0:
            tn += 1
        else:
            fn += 1
    return metrics_from_counts(tp, fp, tn, fn)


def flow_grouped_first_indices(X, flow_keys, min_pkts):
    """First-evaluated snapshot index per flow_key, in
    first-appearance order of the flow keys: the row with the
    smallest pkt_count >= min_pkts (ties -> earliest appearance),
    matching the calibrate() flow-grouping semantics. Flows with
    no row at/above min_pkts are unevaluated and skipped."""
    groups = {}
    order = []
    for i, k in enumerate(flow_keys):
        ks = str(k)
        if ks not in groups:
            groups[ks] = []
            order.append(ks)
        groups[ks].append(i)
    out = []
    for ks in order:
        best = None
        for i in groups[ks]:
            if int(X[i, 0]) >= int(min_pkts) and (
                    best is None or int(X[i, 0]) < int(X[best, 0])):
                best = i
        if best is not None:
            out.append(int(best))
    return out


def evaluate_one_model(name, X, y, flow_keys, row_preds, min_pkts):
    """Row-level and flow-grouped metrics for one model's per-row
    predictions on the test pool. Flow-grouped is primary."""
    y_list = [int(v) for v in np.asarray(y).reshape(-1)]
    grouped_idx = flow_grouped_first_indices(X, flow_keys, min_pkts)
    grouped = confusion_from_preds(
        [y_list[i] for i in grouped_idx],
        [int(row_preds[i]) for i in grouped_idx])
    grouped["evaluated_flows"] = int(len(grouped_idx))
    grouped["total_flows"] = int(len(set(str(k) for k in flow_keys)))
    row_level = confusion_from_preds(y_list, [int(p) for p in row_preds])
    row_level["evaluated_rows"] = int(len(y_list))
    return {"model": name, "primary": "flow_grouped",
            "min_pkts": int(min_pkts),
            "flow_grouped": grouped,
            "row_level": row_level,
            "clean_fpr": float(grouped["clean_fpr"]),
            "malware_detection": float(grouped["malware_detection"]),
            "precision": float(grouped["precision"]),
            "recall": float(grouped["recall"]),
            "f1": float(grouped["f1"]), "mcc": float(grouped["mcc"])}


def og_offload(trainer, Xuse, y, flow_keys, min_pkts):
    """Fraction of benign evaluated test flows whose tier-1 verdict
    is 0 (fast pass / offload), flow-grouped via eval_tier1_nodes."""
    grouped_idx = flow_grouped_first_indices(Xuse, flow_keys, min_pkts)
    evaluated = 0
    fast_pass = 0
    for i in grouped_idx:
        if int(y[i]) != 0:
            continue
        evaluated += 1
        if int(ot.eval_tier1_nodes(trainer.tier1_nodes, Xuse[i])) == 0:
            fast_pass += 1
    return {"evaluated_benign_flows": int(evaluated),
            "tier1_fast_pass": int(fast_pass),
            "offload": float(_rate(fast_pass, evaluated))}


def evaluate_test_models(X_test, y_test, expert_test, flow_keys,
                         vanilla_nodes, adv_nodes, og_unidir, og_bidir):
    """Exact Python evaluation on the test pool rows. Vanilla and
    AdvTrain go through baselines.eval_vanilla_nodes on X12 rows;
    both OG trainers go through predict_cascade (calibrated
    min_pkts / tier2 threshold attrs set by calibrate())."""
    metrics = {}
    vanilla_preds = [int(baselines.eval_vanilla_nodes(
        vanilla_nodes, X_test[i, :12])) for i in range(len(y_test))]
    metrics["vanilla"] = evaluate_one_model(
        "vanilla", X_test, y_test, flow_keys, vanilla_preds, MIN_PKTS)
    adv_preds = [int(baselines.eval_vanilla_nodes(
        adv_nodes, X_test[i, :12])) for i in range(len(y_test))]
    metrics["advtrain"] = evaluate_one_model(
        "advtrain", X_test, y_test, flow_keys, adv_preds, MIN_PKTS)

    X_unidir = zero_bidir_features(X_test)
    unidir_preds = [int(og_unidir.predict_cascade(
        X_unidir[i], int(expert_test[i]))[1])
        for i in range(len(y_test))]
    unidir_min = int(getattr(og_unidir, "min_pkts_to_eval_", MIN_PKTS))
    m_unidir = evaluate_one_model(
        "og_unidir", X_unidir, y_test, flow_keys, unidir_preds,
        unidir_min)
    m_unidir["offload"] = og_offload(
        og_unidir, X_unidir, y_test, flow_keys, unidir_min)
    metrics["og_unidir"] = m_unidir

    # OG-Bidir is a parity-support extra (its CSVs feed the 4.5B
    # parity gate); its metrics are recorded alongside, but the
    # PCAP-native primary model reported in the summary is Unidir.
    bidir_preds = [int(og_bidir.predict_cascade(
        X_test[i], int(expert_test[i]))[1])
        for i in range(len(y_test))]
    bidir_min = int(getattr(og_bidir, "min_pkts_to_eval_", MIN_PKTS))
    m_bidir = evaluate_one_model(
        "og_bidir", X_test, y_test, flow_keys, bidir_preds, bidir_min)
    m_bidir["offload"] = og_offload(
        og_bidir, X_test, y_test, flow_keys, bidir_min)
    m_bidir["parity_support_extra"] = True
    metrics["og_bidir"] = m_bidir
    return metrics


evaluate_models_on_test = evaluate_test_models


def build_summary(receipt):
    r = _as_dict(receipt)
    L = []
    L.append("OrthoGuard-XDP Phase 5 PCAP track summary")
    L.append("== Environment ==")
    env = _as_dict(r.get("environment"))
    L.append("  phase = %s" % _fmt(r.get("phase")))
    L.append("  status = %s" % _fmt(r.get("status")))
    L.append("  uname = %s" % _fmt(env.get("uname")))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  work_dir = %s" % _fmt(env.get("work_dir")))
    L.append("  models_dir = %s" % _fmt(env.get("models_dir")))
    L.append("  infected_ip = %s" % INFECTED_IP)
    L.append("  bpffs = %s" % _fmt(r.get("bpffs")))
    L.append("  attach_capture_rc = %s" % _fmt(r.get("attach_capture_rc")))
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("")
    L.append("== Infected-IP inspection (host tcpdump, before setup) ==")
    inspection = r.get("infected_ip_inspection")
    if isinstance(inspection, list):
        for rec in inspection:
            rec = _as_dict(rec)
            L.append(
                "  %s present=%s total_packets=%s host_pkts=%s "
                "src_pkts=%s dst_pkts=%s infected_present=%s"
                % (rec.get("pcap"), _fmt(rec.get("present")),
                   _fmt(rec.get("total_packets")),
                   _fmt(rec.get("host_pkts")), _fmt(rec.get("src_pkts")),
                   _fmt(rec.get("dst_pkts")),
                   _fmt(rec.get("infected_present"))))
    else:
        L.append("  (none recorded)")
    L.append("")
    L.append("== Capture table ==")
    captures = r.get("captures")
    if isinstance(captures, list):
        for rec in captures:
            rec = _as_dict(rec)
            L.append(
                "  %s pcap=%s rows_total=%s rows_infected_ip=%s "
                "rows_excluded_background=%s rows_kept=%s "
                "replay_rc=%s duration_s=%s error=%s"
                % (rec.get("label"), rec.get("pcap"),
                   _fmt(rec.get("rows_total")),
                   _fmt(rec.get("rows_infected_ip")),
                   _fmt(rec.get("rows_excluded_background")),
                   _fmt(rec.get("rows_kept")),
                   _fmt(rec.get("replay_rc")),
                   _fmt(rec.get("duration_s")), _fmt(rec.get("error"))))
            if rec.get("replay_cmd") is not None:
                L.append("    replay_cmd = %s"
                         % _fmt(rec.get("replay_cmd")))
    else:
        L.append("  (none recorded)")
    L.append("")
    L.append("== Split table (per-class flow counts) ==")
    splits = _as_dict(r.get("splits"))
    for cls in ("benign", "malware"):
        blk = _as_dict(splits.get(cls))
        if blk:
            L.append(
                "  %s flows_total=%s train_flows=%s test_flows=%s "
                "fit_flows=%s calibration_flows=%s rows_total=%s "
                "rows_fit=%s rows_calibration=%s rows_test=%s"
                % (cls, _fmt(blk.get("flows_total")),
                   _fmt(blk.get("train_flows")),
                   _fmt(blk.get("test_flows")),
                   _fmt(blk.get("fit_flows")),
                   _fmt(blk.get("calibration_flows")),
                   _fmt(blk.get("rows_total")),
                   _fmt(blk.get("rows_fit")),
                   _fmt(blk.get("rows_calibration")),
                   _fmt(blk.get("rows_test"))))
    L.append("")
    L.append("== Models ==")
    models = _as_dict(r.get("models"))
    for name in ("vanilla", "advtrain", "og_unidir", "og_bidir"):
        blk = _as_dict(models.get(name))
        if blk:
            L.append("  %s = %s" % (name, _fmt(blk.get("stats")
                                               or blk.get("node_count")
                                               or {k: blk.get(k) for k in
                                                   ("tier1_nodes",
                                                    "expert_nodes",
                                                    "train_accuracy",
                                                    "train_accuracy_orig",
                                                    "n_augmented")
                                                   if k in blk})))
    L.append("  og_unidir is the PCAP-native primary model (bidir=0); "
             "og_bidir is trained identically as a parity-support "
             "extra for the Phase 4.5B parity gate.")
    L.append("  calibration_file = %s" % _fmt(r.get("calibration")))
    L.append("  model_files = vanilla.csv advtrain.csv "
             "ortho_unidir_tier1.csv ortho_unidir_tier2.csv "
             "ortho_bidir_tier1.csv ortho_bidir_tier2.csv "
             "calibration.json heldout_flows18.csv")
    L.append("")
    L.append("== Parity ==")
    parity = _as_dict(r.get("parity"))
    L.append("  rc = %s" % _fmt(parity.get("rc", parity.get("_rc"))))
    L.append("  unit_pass = %s" % _fmt(parity.get("unit_pass")))
    L.append("  parity = %s" % _fmt(parity.get("parity")))
    if parity.get("_error"):
        L.append("  parity_error = %s" % _fmt(parity.get("_error")))
    L.append("")
    L.append("== Metrics (test pool; flow-grouped primary) ==")
    mets = _as_dict(r.get("metrics"))
    for name in ("vanilla", "advtrain", "og_unidir", "og_bidir"):
        blk = _as_dict(mets.get(name))
        fg = _as_dict(blk.get("flow_grouped"))
        rl = _as_dict(blk.get("row_level"))
        if not blk:
            continue
        L.append(
            "  %s flow_grouped tp=%s fp=%s tn=%s fn=%s clean_fpr=%s "
            "malware_detection=%s precision=%s recall=%s f1=%s mcc=%s "
            "evaluated_flows=%s min_pkts=%s"
            % (name, _fmt(fg.get("tp")), _fmt(fg.get("fp")),
               _fmt(fg.get("tn")), _fmt(fg.get("fn")),
               _fmt(fg.get("clean_fpr")),
               _fmt(fg.get("malware_detection")),
               _fmt(fg.get("precision")), _fmt(fg.get("recall")),
               _fmt(fg.get("f1")), _fmt(fg.get("mcc")),
               _fmt(fg.get("evaluated_flows")), _fmt(blk.get("min_pkts"))))
        L.append(
            "    row_level tp=%s fp=%s tn=%s fn=%s clean_fpr=%s "
            "malware_detection=%s precision=%s recall=%s f1=%s mcc=%s"
            % (_fmt(rl.get("tp")), _fmt(rl.get("fp")), _fmt(rl.get("tn")),
               _fmt(rl.get("fn")), _fmt(rl.get("clean_fpr")),
               _fmt(rl.get("malware_detection")),
               _fmt(rl.get("precision")), _fmt(rl.get("recall")),
               _fmt(rl.get("f1")), _fmt(rl.get("mcc"))))
        if blk.get("offload") is not None:
            L.append("    offload = %s" % _fmt(blk.get("offload")))
    L.append("")
    L.append("== Teardown ==")
    tv = _as_dict(r.get("teardown_verification"))
    L.append("  recorded_testbed_pids = %s"
             % _fmt(tv.get("recorded_testbed_pids")))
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
    L.append("  detach = %s" % _fmt(r.get("detach")
                                     or r.get("capture_detach")))
    L.append("")
    L.append("== Definitions ==")
    defs = _as_dict(r.get("definitions"))
    for key in sorted(defs.keys()):
        L.append("  %s: %s" % (key, defs[key]))
    L.append("  %s" % RULE9_DISCLAIMER)
    return "\n".join(L) + "\n"


summary_text = build_summary
write_summary_text = build_summary


def main():
    receipt = {
        "phase": "phase5b-pcap",
        "environment": {"uname": "", "python_executable": VENV_PY,
                        "disclaimer": RULE9_DISCLAIMER,
                        "work_dir": str(WORK), "models_dir": str(MODELS_DIR),
                        "infected_ip": INFECTED_IP},
        "status": "success",
        "tools": {},
        "infected_ip_inspection": [],
        "captures": [],
        "splits": {},
        "models": {},
        "calibration": {},
        "parity": {},
        "metrics": {},
        "definitions": {
            "infected_host_filtering": (
                "ctu_tcp (malware source) rows are kept iff "
                "src_ip==INFECTED_IP or dst_ip==INFECTED_IP "
                "(label=1, family=malware_real); every other row is "
                "counted in rows_excluded_background and is not used. "
                "Benign PCAPs (smallFlows, ctu_normal) keep all rows "
                "(label=0, family=benign_real); their rows_infected_ip "
                "count is recorded for transparency only."),
            "split": (
                "Per class (benign pool, malware pool), unique "
                "flow_keys in first-appearance order are split "
                "flow-disjoint: first 60% of flows -> train pool, "
                "last 40% -> test pool; within train flows, first "
                "80% -> fit pool, last 20% -> calibration pool."),
            "replay_pacing": (
                "Each capture replays from og_att with verbatim "
                "tcpreplay flags --intf1=veth_att --pps=2000 "
                "--limit=20000 (pps=2000, limit=20000 packets), "
                "recorded per session as replay_cmd."),
            "primary_metrics": (
                "Flow-grouped first-evaluated snapshots are primary: "
                "per flow_key the first evaluated row (smallest "
                "pkt_count >= min_pkts; MIN_PKTS=5 for Vanilla/"
                "AdvTrain, the calibrated min_pkts_to_eval_ for OG) "
                "gives one tp/fp/tn/fn verdict per flow. clean_fpr "
                "= fp/(fp+tn), malware_detection = recall, and "
                "precision/recall/F1/MCC come from "
                "ot.precision_recall_f1_mcc on the flow-grouped "
                "counts. Row-level counts over all test rows are "
                "recorded alongside. OG offload is the fraction of "
                "benign evaluated test flows with tier1==0."),
            "native_model": (
                "OG-Unidir (bidir=0) is the PCAP-native primary "
                "model: capture attach and og-set-config both use "
                "bidir=0. OG-Bidir is trained and calibrated "
                "identically on the same pools and exported only as "
                "a parity-support extra so the Phase 4.5B parity "
                "gate finds both bidir and unidir model files; the "
                "calibration.json bidir section mirrors the unidir "
                "cfg per spec, while each trainer's own calibration "
                "is recorded in receipt models."),
            "zero_row_pcap_policy": (
                "A PCAP capture yielding 0 rows (or 0 kept "
                "infected-host rows for ctu_tcp) records an error "
                "for that PCAP and collection continues with the "
                "others. Status stays success only if >=1 benign "
                "capture and the malware capture produce kept rows "
                "and all fatal gates (setup/attach/train/parity) "
                "pass; parity rc!=0 forces status=error."),
            "rule9": RULE9_DISCLAIMER,
        },
    }
    state = {"attached": None}
    error = None
    parity_error = None
    try:
        uname_res = run(["uname", "-a"], timeout=30)
        receipt["environment"]["uname"] = (uname_res.stdout or "").strip()
        WORK.mkdir(parents=True, exist_ok=True)
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        for required in [LOADER, TIER1_OBJ, TIER2_OBJ, LAN_OBJ,
                         SETUP_SCRIPT, TEARDOWN_SCRIPT, PARITY_SCRIPT,
                         REPO / "control_plane" / "ortho_trainer.py",
                         REPO / "control_plane" / "baselines.py"]:
            if not Path(required).exists():
                raise RuntimeError("preflight missing file: %s" % required)
        receipt["tools"] = {
            name: _tool_version(name) for name in ("tcpdump", "tcpreplay")}
        receipt["bpffs"] = ensure_bpffs_host()
        if not receipt["bpffs"]["mounted"]:
            raise RuntimeError("bpffs not mounted on host: %s"
                               % receipt["bpffs"])

        # ---- Step 1: infected-IP inspection (host-side, pre-setup) ----
        inspection = []
        inspection_by_file = {}
        for spec in PCAP_SPECS:
            rec = inspect_infected_ip_pcap(DATASETS / spec["filename"])
            rec["label"] = str(spec["label"])
            rec["kind"] = str(spec["kind"])
            inspection.append(rec)
            inspection_by_file[str(spec["filename"])] = rec
        receipt["infected_ip_inspection"] = inspection

        # ---- Setup testbed, attach OG, loose capture config ----
        setup_res = run(["bash", str(SETUP_SCRIPT)], timeout=600)
        receipt["setup_log_tail"] = _tail(setup_res.stdout, 4000)
        receipt["setup_stderr_tail"] = _tail(setup_res.stderr)
        if setup_res.returncode != 0:
            raise RuntimeError("setup_testbed failed rc=%d: %s"
                               % (setup_res.returncode,
                                  (setup_res.stderr or "")[-2000:]))
        attach_res = og_attach(enforce=0, bidir=0, victim_ip="0.0.0.0",
                               admission=1, min_pkts=5, ringbuf=0)
        receipt["attach_capture_rc"] = int(attach_res.returncode)
        receipt["attach_capture_stderr_tail"] = _tail(attach_res.stderr)
        try:
            receipt["attach_capture"] = parse_json_lastline(
                attach_res.stdout)
        except ValueError as exc:
            receipt["attach_capture"] = {"_parse_error": str(exc)}
        if attach_res.returncode != 0:
            raise RuntimeError("og-attach (capture) failed rc=%d: %s"
                               % (attach_res.returncode,
                                  (attach_res.stderr or "")[-2000:]))
        state["attached"] = "og"
        og_set_config(enforce=0, bidir=0, admission=1, ringbuf=0,
                      capture_horizons=1, min_pkts=5)
        receipt["stats_after_attach"] = _check_stats(
            og_stats(), "phase5bpcap:after_attach")

        # ---- Step 2: PCAP capture sessions (consumer 45 s each) ----
        pools = {"benign": [], "malware": []}
        captures = []
        for spec in PCAP_SPECS:
            path = DATASETS / spec["filename"]
            insp = inspection_by_file.get(str(spec["filename"]), {})
            if not insp.get("present") or not path.is_file():
                captures.append({
                    "label": str(spec["label"]),
                    "pcap": str(spec["filename"]), "path": str(path),
                    "kind": str(spec["kind"]), "present": False,
                    "rows_total": 0, "rows_infected_ip": 0,
                    "rows_excluded_background": 0, "rows_kept": 0,
                    "replay_cmd": None, "replay_rc": None,
                    "duration_s": 0.0, "ok": False,
                    "error": "missing pcap file; session skipped"})
                continue
            cap_rec, kept_rows = capture_pcap_session(spec, path)
            captures.append(cap_rec)
            if str(spec["kind"]) == "benign":
                pools["benign"].extend(kept_rows)
            else:
                pools["malware"].extend(kept_rows)
        receipt["captures"] = captures
        receipt["capture_table"] = captures

        # Detach the capture stack before the (Python-only) train /
        # parity / eval phases (4B capture_detach pattern); the
        # finally block re-detaches if anything is still attached.
        if state.get("attached") == "og":
            dres = og_detach()
            receipt["capture_detach"] = {
                "rc": int(dres.returncode),
                "stderr_tail": _tail(dres.stderr)}
            if dres.returncode != 0:
                raise RuntimeError("og-detach (capture) failed rc=%d: %s"
                                   % (dres.returncode,
                                      (dres.stderr or "")[-2000:]))
            state["attached"] = None

        if not pools["benign"] or not pools["malware"]:
            raise RuntimeError(
                "insufficient captured rows: benign_rows=%d "
                "malware_rows=%d (need >=1 benign capture and >=1 "
                "infected-host malware capture with kept rows)"
                % (len(pools["benign"]), len(pools["malware"])))

        # ---- Step 3: per-class flow-disjoint temporal split ----
        splits, split_record = split_pools_per_class(pools)
        receipt["splits"] = split_record
        receipt["split_table"] = split_record
        fit_rows = splits["fit"]
        cal_rows = splits["calibration"]
        test_rows = splits["test"]

        def _split_class_counts(rows):
            counts = {}
            for row in rows:
                counts[str(row.get("family", ""))] = (
                    counts.get(str(row.get("family", "")), 0) + 1)
            return counts

        for split_name, split_rows in (("fit", fit_rows),
                                       ("calibration", cal_rows),
                                       ("test", test_rows)):
            yc = _split_class_counts(split_rows)
            if yc.get("benign_real", 0) == 0 or yc.get(
                    "malware_real", 0) == 0:
                raise RuntimeError(
                    "%s pool lacks both classes: %s"
                    % (split_name, yc))

        X_fit, y_fit, expert_fit, families_fit, _fit_keys = (
            pool_to_arrays(fit_rows))
        X_cal, y_cal, expert_cal, families_cal, cal_flow_keys = (
            pool_to_arrays(cal_rows))
        X_test, y_test, expert_test, _families_test, test_flow_keys = (
            pool_to_arrays(test_rows))

        # ---- Step 4: train on the fit pool, calibrate on cal pool ----
        vanilla_nodes, vanilla_stats = baselines.train_vanilla(
            X_fit[:, :12], y_fit, families=families_fit)
        baselines.write_vanilla_csv(vanilla_nodes,
                                    str(MODELS_DIR / "vanilla.csv"))
        adv_nodes, adv_stats = baselines.train_advtrain(
            X_fit[:, :12], y_fit, families=families_fit)
        baselines.write_vanilla_csv(adv_nodes,
                                    str(MODELS_DIR / "advtrain.csv"))

        og_unidir = ot.OrthoGuardTrainer(bidir=False)
        og_unidir.fit(X_fit, y_fit, expert_fit, families=families_fit)
        X_cal_unidir = zero_bidir_features(X_cal)
        calib_u = og_unidir.calibrate(
            X_cal_unidir, y_cal, families_cal, expert_cal,
            flow_keys=cal_flow_keys, alpha_fpr=0.05)
        og_unidir.export_tier1_csv(
            str(MODELS_DIR / "ortho_unidir_tier1.csv"))
        og_unidir.export_tier2_csv(
            str(MODELS_DIR / "ortho_unidir_tier2.csv"))

        # OG-Bidir trained/calibrated identically on the same pools
        # purely so the Phase 4.5B parity gate finds both directions.
        og_bidir = ot.OrthoGuardTrainer(bidir=True)
        og_bidir.fit(X_fit, y_fit, expert_fit, families=families_fit)
        calib_b = og_bidir.calibrate(
            X_cal, y_cal, families_cal, expert_cal,
            flow_keys=cal_flow_keys, alpha_fpr=0.05)
        og_bidir.export_tier1_csv(
            str(MODELS_DIR / "ortho_bidir_tier1.csv"))
        og_bidir.export_tier2_csv(
            str(MODELS_DIR / "ortho_bidir_tier2.csv"))

        unidir_entry = calibration_entry(og_unidir, calib_u)
        bidir_entry_actual = calibration_entry(og_bidir, calib_b)
        # calibration.json per spec: unidir carries its actual
        # calibration_ keys and the bidir section mirrors the same
        # unidir cfg. The bidir trainer's own calibration entry is
        # still recorded in receipt["models"]["og_bidir"] below.
        calibration_cfg = {"unidir": unidir_entry,
                           "bidir": dict(unidir_entry)}
        with open(MODELS_DIR / "calibration.json", "w",
                  encoding="utf-8") as fh:
            json.dump(calibration_cfg, fh, indent=2, sort_keys=True)
            fh.write("\n")
        receipt["calibration"] = calibration_cfg
        receipt["models"] = {
            "vanilla": vanilla_stats,
            "advtrain": adv_stats,
            "og_unidir": dict(
                og_unidir.stats_,
                calibration=_as_dict(og_unidir.calibration_)
                or _as_dict(calib_u),
                primary_pcap_native=True),
            "og_bidir": dict(
                og_bidir.stats_,
                calibration=_as_dict(og_bidir.calibration_)
                or _as_dict(calib_b),
                calibration_entry_actual=bidir_entry_actual,
                parity_support_extra=True,
                note=("trained/calibrated identically on the same "
                      "fit/calibration pools for the Phase 4.5B "
                      "parity gate; OG-Unidir (bidir=0) is the "
                      "PCAP-native primary model. calibration.json "
                      "bidir section mirrors the unidir cfg.")),
        }

        # heldout18 for parity = TEST pool rows.
        heldout_path = MODELS_DIR / "heldout_flows18.csv"
        write_heldout18(heldout_path, test_rows)
        receipt["heldout18"] = str(heldout_path)

        # ---- Step 5: Phase 4.5B parity gate (fatal, after receipts) ----
        # Parity runs before test evaluation; a parity failure is
        # recorded prominently and raised only after metrics are
        # collected and receipts are written (finally), so the
        # receipt always carries both the parity record and metrics.
        parity_cmd = [VENV_PY, str(PARITY_SCRIPT), "--mode", "all",
                      "--model-dir", str(MODELS_DIR),
                      "--heldout18", str(heldout_path),
                      "--workdir", str(WORK / "parity")]
        receipt["parity_cmd"] = parity_cmd
        parity_rec = {"rc": None, "_rc": None, "parity": None,
                      "unit_pass": None, "unit": None}
        try:
            parity_res = run(parity_cmd, timeout=PARITY_TIMEOUT_S)
        except subprocess.TimeoutExpired as exc:
            parity_rec["timeout"] = True
            parity_rec["stdout_tail"] = _tail(_timeout_text(exc.stdout),
                                              3000)
            parity_rec["stderr_tail"] = _tail(_timeout_text(exc.stderr),
                                              3000)
            parity_error = RuntimeError(
                "parity gate timeout after %ss" % PARITY_TIMEOUT_S)
        except Exception as exc:
            parity_rec["_error"] = "%s: %s" % (type(exc).__name__, exc)
            parity_error = RuntimeError(
                "parity gate failed to run: %s" % parity_rec["_error"])
        else:
            parity_rec["rc"] = int(parity_res.returncode)
            parity_rec["_rc"] = int(parity_res.returncode)
            parity_rec["timeout"] = False
            parity_rec["stdout_tail"] = _tail(parity_res.stdout, 3000)
            parity_rec["stderr_tail"] = _tail(parity_res.stderr, 3000)
            try:
                parsed = parse_json_lastline(parity_res.stdout)
            except ValueError as exc:
                parity_rec["_error"] = "parity stdout unparseable: %s" % exc
                parity_error = RuntimeError(
                    "parity gate stdout unparseable rc=%d: %s"
                    % (parity_res.returncode, str(exc)[:1000]))
            else:
                parity_rec["parity"] = parsed.get("parity")
                parity_rec["unit"] = parsed.get("unit")
                parity_rec["unit_pass"] = _as_dict(
                    parsed.get("unit")).get("pass")
                mismatches = {}
                pentry = parity_rec["parity"]
                if isinstance(pentry, dict):
                    for key, entry in pentry.items():
                        pent = _as_dict(entry)
                        mismatches[key] = pent.get("mismatches")
                parity_rec["mismatches"] = mismatches
                parity_ok = bool(
                    int(parity_res.returncode) == 0
                    and parity_rec["unit_pass"] is True
                    and isinstance(pentry, dict) and pentry
                    and all(_as_dict(v).get("mismatches") == 0
                            and _as_int(_as_dict(v).get("c_rc", -1)) == 0
                            for v in pentry.values()))
                if not parity_ok:
                    parity_error = RuntimeError(
                        "parity gate failed rc=%d unit_pass=%s "
                        "mismatches=%s"
                        % (int(parity_res.returncode),
                           parity_rec["unit_pass"], mismatches))
        if parity_error is not None:
            parity_rec["_error"] = str(parity_error)
        receipt["parity"] = parity_rec

        # ---- Step 6: exact Python evaluation on the test pool ----
        receipt["metrics"] = evaluate_test_models(
            X_test, y_test, expert_test, test_flow_keys,
            vanilla_nodes, adv_nodes, og_unidir, og_bidir)

        if parity_error is not None:
            raise parity_error
    except Exception as exc:
        error = exc
        receipt["status"] = "error"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
        if parity_error is not None and "parity" not in receipt:
            receipt["parity_error"] = str(parity_error)
    finally:
        try:
            if state.get("attached") == "og":
                dres = og_detach()
                receipt["detach"] = {"rc": int(dres.returncode),
                                     "stderr_tail": _tail(dres.stderr)}
                if dres.returncode == 0:
                    state["attached"] = None
        except Exception as exc:
            receipt["detach_error"] = "%s: %s" % (type(exc).__name__, exc)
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
            fh.write(build_summary(receipt))
    if error is not None:
        raise error
    return 0


if __name__ == "__main__":
    raise SystemExit(main())