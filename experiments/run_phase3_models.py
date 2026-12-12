#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 3 live evaluation orchestrator (primary/root only).

Sequence: Exp3A calibrated slowloris saturation (undefended) -> leak-free
train/held-out live capture (enforce=0, bidir=1) -> train Vanilla /
AdvTrain / OrthoGuard-Unidir / OrthoGuard-Bidir (+ CostAware-Static) ->
parity gate -> Exp3B cascaded vs tier2-always-on clean trade-off +
trained-model benches -> Exp3C four-defense live comparison.
Teardown always runs in finally; receipts:
docs/receipts/phase3-models-eval.json + phase3-models-summary.txt.

Detection/FPR use LATCHED lifetime counters (unique_flows_eval /
unique_flows_flagged deltas per session). ASR definitions and the F1
pool are documented in the summary Definitions section.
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
WORK = Path("/tmp/og_phase3")
MODELS_DIR = REPO / "models" / "phase3"
LOADER = REPO / "data_plane" / "og_loader"
LOADER_DIR = REPO / "data_plane"
VANILLA_OBJ = LOADER_DIR / "vanilla_xdp.bpf.o"
NOOP_OBJ = LOADER_DIR / "xdp_pass_noop.bpf.o"
TIER1_OBJ = LOADER_DIR / "orthoguard_tier1.bpf.o"
TIER2_OBJ = LOADER_DIR / "orthoguard_tier2.bpf.o"
LAN_OBJ = LOADER_DIR / "orthoguard_lan_rx.bpf.o"
SETUP_SCRIPT = REPO / "testbed" / "setup_testbed.sh"
TEARDOWN_SCRIPT = REPO / "testbed" / "teardown_testbed.sh"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase3-models-eval.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase3-models-summary.txt"
C2_STATS_PATH = "/tmp/og_testbed/c2_stats.json"
PARITY_SCRIPT = REPO / "control_plane" / "test_phase3_trainer.py"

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
DUR_3A = 20
DUR_CLEAN_EVAL = 15
DUR_ATTACK_EVAL = 15
DUR_FLOOD_EVAL = 12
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


# ---------------------------------------------------------------------------
# Loader / config helpers
# ---------------------------------------------------------------------------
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
    kernel_vals, wall_vals, parsed, rcs = [], [], [], []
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
        kv = obj.get("kernel_duration_ns_per_pkt")
        wv = obj.get("wall_ns_per_pkt", obj.get("duration_ns_per_pkt"))
        kernel_vals.append(float(kv) if kv is not None else None)
        wall_vals.append(float(wv) if wv is not None else None)
    kmed, kiqr, kvals = median_iqr(kernel_vals)
    wmed, wiqr, wvals = median_iqr(wall_vals)
    return {"trials": parsed, "rcs": rcs,
            "kernel_median_ns": kmed, "kernel_iqr_ns": kiqr,
            "kernel_trials_ns": kvals,
            "wall_median_ns": wmed, "wall_iqr_ns": wiqr,
            "wall_trials_ns": wvals}


def rows_to_X(rows):
    X = np.zeros((len(rows), 18), dtype=np.int64)
    expert = np.zeros((len(rows),), dtype=np.int64)
    for i, r in enumerate(rows):
        for j, name in enumerate(ot.FEATURE_NAMES):
            X[i, j] = _as_int(r.get(name, 0))
        expert[i] = _as_int(r.get("expert_id", 0))
    return X, expert


def main():
    receipt = {
        "phase": "phase3-models",
        "environment": {"uname": "", "python_executable": VENV_PY,
                        "disclaimer": RULE9_DISCLAIMER,
                        "nginx_conf": {"worker_connections": 64,
                                       "client_header_timeout": "15s"}},
        "status": "success",
    }
    state = {"attached": None}  # None | "og" | "vanilla"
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
                         PARITY_SCRIPT,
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

        # ---- Exp 3A: calibrated slowloris saturation (undefended) ----
        def probe_session(extra_specs, duration):
            specs = list(extra_specs)
            specs.append(("probe", "attack_engine/benign_traffic.py",
                          benign_args(duration, 1, SRC_NORMAL,
                                      probe_only=True, probe_interval=1.0)))
            sess = session_agents(specs, duration)
            probe = _as_dict(sess["agents"].get("probe"))
            succ = _rate(probe.get("http_200", 0),
                         probe.get("flows_attempted", 0))
            return {"agents": sess["agents"], "agent_rc": sess["agent_rc"],
                    "probe": probe, "probe_success_rate": succ,
                    "below_025": bool(succ < 0.25)}
        exp3a = {}
        clean_sess = session_agents(
            [("probe", "attack_engine/benign_traffic.py",
              benign_args(10, 1, SRC_NORMAL, probe_only=True,
                          probe_interval=1.0))], 10)
        clean_probe = _as_dict(clean_sess["agents"].get("probe"))
        exp3a["clean_probe"] = {
            "probe": clean_probe,
            "probe_success_rate": _rate(clean_probe.get("http_200", 0),
                                       clean_probe.get("flows_attempted", 0))}
        for mode_key, mode in (("baseline", "baseline"),
                               ("evasive", "evasive")):
            exp3a[mode_key] = probe_session(
                [("slowloris", "attack_engine/attack_slowloris.py",
                  slowloris_args(mode, DUR_3A, 160))], DUR_3A)
        receipt["exp3a"] = exp3a

        # ---- Capture attach (OG, enforce=0, bidir=1, admission=1) ----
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
        og_set_config(enforce=0, bidir=1, admission=1, force_t2=0, ringbuf=0)

        def capture(label, script, sargs, duration, heldout=False):
            og_clear_state()
            sess = session_agents([(label, script, sargs)], duration)
            sub = "heldout" if heldout else "train"
            dump_path = WORK / "data" / sub / ("%s.csv" % label)
            dres = og_dump("combined", dump_path)
            if dres.returncode != 0:
                raise RuntimeError(
                    "og-dump-flows failed for %s rc=%d: %s"
                    % (label, dres.returncode,
                       (dres.stderr or "")[-2000:]))
            rows = read_dump_rows(dump_path)
            return {"agent": sess["agents"].get(label),
                    "agent_rc": sess["agent_rc"].get(label),
                    "stderr_tail": sess["stderr_tail"].get(label),
                    "dump_path": str(dump_path), "rows": rows,
                    "rows_count": len(rows)}

        train_sessions = {}
        train_sessions["benign_normal"] = capture(
            "benign_normal", "attack_engine/benign_traffic.py",
            benign_args(DUR_TRAIN_BENIGN, 4, SRC_NORMAL), DUR_TRAIN_BENIGN)
        train_sessions["benign_3g"] = capture(
            "benign_3g", "attack_engine/benign_traffic.py",
            benign_args(DUR_TRAIN_BENIGN, 4, SRC_3G), DUR_TRAIN_BENIGN)
        train_sessions["slowloris_base"] = capture(
            "slowloris_base", "attack_engine/attack_slowloris.py",
            slowloris_args("baseline", DUR_TRAIN_SLOW, 160), DUR_TRAIN_SLOW)
        train_sessions["flood_base"] = capture(
            "flood_base", "attack_engine/attack_http_flood.py",
            flood_args("baseline", DUR_TRAIN_FLOOD, 4), DUR_TRAIN_FLOOD)
        train_sessions["tls_c2_base"] = capture(
            "tls_c2_base", "attack_engine/attack_tls_c2.py",
            tls_args("baseline", DUR_TRAIN_C2, 4), DUR_TRAIN_C2)
        heldout_sessions = {}
        heldout_sessions["benign_normal"] = capture(
            "benign_normal", "attack_engine/benign_traffic.py",
            benign_args(DUR_HELDOUT, 2, SRC_NORMAL), DUR_HELDOUT, heldout=True)
        heldout_sessions["benign_3g"] = capture(
            "benign_3g", "attack_engine/benign_traffic.py",
            benign_args(DUR_HELDOUT, 2, SRC_3G), DUR_HELDOUT, heldout=True)
        heldout_sessions["slowloris_base"] = capture(
            "slowloris_base", "attack_engine/attack_slowloris.py",
            slowloris_args("baseline", DUR_HELDOUT, 160), DUR_HELDOUT,
            heldout=True)
        heldout_sessions["flood_base"] = capture(
            "flood_base", "attack_engine/attack_http_flood.py",
            flood_args("baseline", DUR_HELDOUT, 4), DUR_HELDOUT, heldout=True)
        heldout_sessions["tls_c2_base"] = capture(
            "tls_c2_base", "attack_engine/attack_tls_c2.py",
            tls_args("baseline", DUR_HELDOUT, 2), DUR_HELDOUT, heldout=True)

        def dataset_counts(sessions):
            per = {k: int(v["rows_count"]) for k, v in sessions.items()}
            benign = per.get("benign_normal", 0) + per.get("benign_3g", 0)
            attack = sum(per.get(k, 0) for k in
                         ("slowloris_base", "flood_base", "tls_c2_base"))
            return {"per_label": per, "benign": int(benign),
                    "attack": int(attack)}
        receipt["dataset"] = {"train": dataset_counts(train_sessions),
                              "heldout": dataset_counts(heldout_sessions)}

        # Combined heldout file for parity (saved under models/phase3/).
        heldout_path = MODELS_DIR / "heldout_flows18.csv"
        with open(heldout_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(list(ot.FEATURE_NAMES)
                       + ["expert_id", "label", "src_ip", "dst_ip",
                          "src_port", "dst_port", "proto"])
            for label_key, sess in heldout_sessions.items():
                lab = 0 if label_key.startswith("benign") else 1
                for r in sess["rows"]:
                    w.writerow([r.get(nm, "0") for nm in ot.FEATURE_NAMES]
                               + [r.get("expert_id", "0"), lab,
                                  r.get("src_ip", ""), r.get("dst_ip", ""),
                                  r.get("src_port", ""), r.get("dst_port", ""),
                                  r.get("proto", "")])

        # ---- Train all model stacks on the same split ----
        def stack_rows(sessions, keys):
            rows = []
            labels = []
            for k in keys:
                lab = 0 if k.startswith("benign") else 1
                for r in sessions[k]["rows"]:
                    rows.append(r)
                    labels.append(lab)
            return rows, np.array(labels, dtype=np.int64)
        tr_rows, y_train = stack_rows(
            train_sessions,
            ["benign_normal", "benign_3g", "slowloris_base",
             "flood_base", "tls_c2_base"])
        X_train, expert_train = rows_to_X(tr_rows)
        X12_train = X_train[:, :12]

        vanilla_nodes, vanilla_train_stats = baselines.train_vanilla(X12_train, y_train)
        baselines.write_vanilla_csv(vanilla_nodes, str(MODELS_DIR / "vanilla.csv"))
        adv_nodes, adv_stats = baselines.train_advtrain(X12_train, y_train)
        baselines.write_vanilla_csv(adv_nodes, str(MODELS_DIR / "advtrain.csv"))

        def cascade_accuracy(trainer, Xuse):
            if len(y_train) == 0:
                return 0.0
            correct = 0
            for i in range(len(y_train)):
                _t1, fin, _w, _d = trainer.predict_cascade(
                    Xuse[i], int(expert_train[i]))
                if int(fin) == int(y_train[i]):
                    correct += 1
            return correct / float(len(y_train))

        og_bidir = ot.OrthoGuardTrainer(bidir=True)
        og_bidir.fit(X_train, y_train, expert_train)
        og_bidir.export_tier1_csv(str(MODELS_DIR / "ortho_bidir_tier1.csv"))
        og_bidir.export_tier2_csv(str(MODELS_DIR / "ortho_bidir_tier2.csv"))
        og_unidir = ot.OrthoGuardTrainer(bidir=False)
        og_unidir.fit(X_train, y_train, expert_train)
        og_unidir.export_tier1_csv(str(MODELS_DIR / "ortho_unidir_tier1.csv"))
        og_unidir.export_tier2_csv(str(MODELS_DIR / "ortho_unidir_tier2.csv"))
        X12_zeroed = X_train.copy()
        # Unidir accuracy uses zeroed 15..17 features (trainer zeroes internally).
        X_unidir = X_train.copy()
        X_unidir[:, 15] = 0
        X_unidir[:, 16] = 0
        X_unidir[:, 17] = 0
        static_vnodes, static_t2, static_stats = \
            baselines.train_costaware_static(X_train, y_train)
        baselines.write_vanilla_csv(
            static_vnodes, str(MODELS_DIR / "costaware_static_vanilla.csv"))
        baselines.write_tier2_csv(
            static_t2, str(MODELS_DIR / "costaware_static_tier2.csv"))
        receipt["models"] = {
            "vanilla": vanilla_train_stats,
            "advtrain": adv_stats,
            "og_bidir": dict(og_bidir.stats_,
                             train_accuracy_cascade=cascade_accuracy(
                                 og_bidir, X_train)),
            "og_unidir": dict(og_unidir.stats_,
                              train_accuracy_cascade=cascade_accuracy(
                                  og_unidir, X_unidir)),
            "costaware_static": static_stats,
        }

        # ---- Parity gate (fatal) ----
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
        if parity_res.returncode != 0:
            raise RuntimeError(
                "parity gate failed rc=%d: %s"
                % (parity_res.returncode,
                   ((parity_res.stdout or "") + (parity_res.stderr or ""))[-3000:]))

        # ---- Exp 3B: cascaded vs tier2-always-on + trained benches ----
        def load_models_cmd(bank, t1_name, t2_name):
            res = og_loader("og-load-models", PIN_DIR, "--bank", str(bank),
                            "--tier1", str(MODELS_DIR / t1_name),
                            "--tier2", str(MODELS_DIR / t2_name), timeout=180)
            if res.returncode != 0:
                raise RuntimeError("og-load-models failed rc=%d: %s"
                                   % (res.returncode,
                                      (res.stderr or "")[-2000:]))
            return res
        load_models_cmd(0, "ortho_bidir_tier1.csv", "ortho_bidir_tier2.csv")
        og_set_config(enforce=1, bidir=1, admission=1, force_t2=0, ringbuf=0,
                      bank=0, sticky_weight_x10=20, tier2_threshold=0)

        def clean_eval(label, src_ip):
            og_clear_state()
            before = og_stats()
            sess = session_agents(
                [("benign", "attack_engine/benign_traffic.py",
                  benign_args(DUR_CLEAN_EVAL, 4, src_ip))], DUR_CLEAN_EVAL)
            after = og_stats()
            delta = stats_delta(before, after, OG_STATS_KEYS)
            denom = delta.get("tier1_fast_pass", 0) + delta.get("tier1_escalate_t2", 0)
            return {"agent": sess["agents"].get("benign"),
                    "agent_rc": sess["agent_rc"].get("benign"),
                    "offload": _rate(delta.get("tier1_fast_pass", 0), denom),
                    "clean_fpr_latched": _rate(
                        delta.get("unique_flows_flagged", 0),
                        delta.get("unique_flows_eval", 0)),
                    "stats_delta": delta}

        cascaded = {"normal": clean_eval("normal", SRC_NORMAL),
                    "3g": clean_eval("3g", SRC_3G)}
        og_set_config(force_t2=1)
        always = {"normal": clean_eval("normal", SRC_NORMAL),
                  "3g": clean_eval("3g", SRC_3G)}
        og_set_config(force_t2=0)
        bench_heldout = str(MODELS_DIR / "heldout_flows18.csv")
        receipt["exp3b"] = {
            "cascaded": cascaded,
            "always_tier2": always,
            "bench": {
                "vanilla": bench_trials(
                    [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
                     str(MODELS_DIR / "vanilla.csv"), "--repeats",
                     str(BENCH_REPEATS)]),
                "advtrain": bench_trials(
                    [str(LOADER), "bench", str(VANILLA_OBJ), "--model",
                     str(MODELS_DIR / "advtrain.csv"), "--repeats",
                     str(BENCH_REPEATS)]),
                "og_fast": bench_trials(
                    [str(LOADER), "og-bench", str(TIER1_OBJ), str(TIER2_OBJ),
                     "--tier1-model", str(MODELS_DIR / "ortho_bidir_tier1.csv"),
                     "--tier2-model", str(MODELS_DIR / "ortho_bidir_tier2.csv"),
                     "--mode", "fast_pass", "--repeats", str(BENCH_REPEATS),
                     "--input-flows", bench_heldout]),
                "og_slow": bench_trials(
                    [str(LOADER), "og-bench", str(TIER1_OBJ), str(TIER2_OBJ),
                     "--tier1-model", str(MODELS_DIR / "ortho_bidir_tier1.csv"),
                     "--tier2-model", str(MODELS_DIR / "ortho_bidir_tier2.csv"),
                     "--mode", "slow_tier2", "--repeats", str(BENCH_REPEATS),
                     "--input-flows", bench_heldout]),
            },
        }

        # ---- Exp 3C: four-defense live comparison ----
        def detach_current(fatal=True):
            nonlocal_state = state["attached"]
            if nonlocal_state == "og":
                res = og_detach()
                if fatal and res.returncode != 0:
                    raise RuntimeError("og-detach failed rc=%d: %s"
                                       % (res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = None
                return res
            if nonlocal_state == "vanilla":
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
            if name in ("vanilla", "advtrain"):
                res = vanilla_attach(MODELS_DIR / ("%s.csv" % name))
                if res.returncode != 0:
                    raise RuntimeError("%s attach failed rc=%d: %s"
                                       % (name, res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = "vanilla"
            else:
                bidir = 1 if name == "og_bidir" else 0
                prefix = "ortho_bidir" if bidir else "ortho_unidir"
                res = og_attach(enforce=1, bidir=bidir, ringbuf=0, force_t2=0,
                                tier1_model=MODELS_DIR / ("%s_tier1.csv" % prefix),
                                tier2_model=MODELS_DIR / ("%s_tier2.csv" % prefix))
                if res.returncode != 0:
                    raise RuntimeError("%s og-attach failed rc=%d: %s"
                                       % (name, res.returncode,
                                          (res.stderr or "")[-2000:]))
                state["attached"] = "og"
                og_set_config(enforce=1, bidir=bidir, admission=1, force_t2=0,
                              ringbuf=0, bank=0, sticky_weight_x10=20,
                              tier2_threshold=0)

        def eval_session(defense, specs, duration, is_tls=False,
                         with_probe=False):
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
            dump_path = WORK / ("3c_%s_%s.csv" % (defense, specs[0][0]))
            if is_og:
                dres = og_dump("combined", dump_path)
            else:
                dres = vanilla_dump(dump_path)
            dump_error = None
            if dres.returncode != 0:
                dump_error = (dres.stderr or "")[-2000:]
            rows = read_dump_rows(dump_path) if dump_error is None else []
            out = {
                "agents": sess["agents"], "agent_rc": sess["agent_rc"],
                "stderr_tail": sess["stderr_tail"],
                "stats_delta": delta,
                "stats_before_rc": _as_dict(before).get("_rc"),
                "stats_after_rc": _as_dict(after).get("_rc"),
                "dump_error": dump_error,
                "dump_counts": dump_counts(rows),
                "latched_eval_delta": int(delta.get("unique_flows_eval", 0)),
                "latched_flagged_delta": int(
                    delta.get("unique_flows_flagged", 0)),
                "detection_latched": _rate(
                    delta.get("unique_flows_flagged", 0),
                    delta.get("unique_flows_eval", 0)),
            }
            if is_tls:
                after_c2 = read_c2_stats()
                out["c2_valid_delta"] = int(c2_valid_delta(c2_before, after_c2))
            return out

        def f1_for(attack_sess, clean_eval_delta, clean_flagged_delta):
            tp = int(attack_sess.get("latched_flagged_delta", 0))
            fn = int(attack_sess.get("latched_eval_delta", 0)) - tp
            fp = int(clean_flagged_delta)
            tn = int(clean_eval_delta) - fp
            prec = _rate(tp, tp + fp)
            rec = _rate(tp, tp + fn)
            f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
            return {"tp": tp, "fn": int(fn), "fp": fp, "tn": int(tn),
                    "precision": prec, "recall": rec, "f1": float(f1)}

        exp3c = {}
        for defense in ("vanilla", "advtrain", "og_unidir", "og_bidir"):
            attach_defense(defense)
            entry = {}
            entry["clean_normal"] = eval_session(
                defense,
                [("benign", "attack_engine/benign_traffic.py",
                  benign_args(DUR_CLEAN_EVAL, 4, SRC_NORMAL))],
                DUR_CLEAN_EVAL)
            entry["clean_3g"] = eval_session(
                defense,
                [("benign", "attack_engine/benign_traffic.py",
                  benign_args(DUR_CLEAN_EVAL, 4, SRC_3G))],
                DUR_CLEAN_EVAL)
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
            probe_spec = ("probe", "attack_engine/benign_traffic.py",
                          benign_args(DUR_ATTACK_EVAL, 1, SRC_NORMAL,
                                      probe_only=True, probe_interval=1.0))
            base = {}
            base["slowloris"] = eval_session(
                defense,
                [("slowloris", "attack_engine/attack_slowloris.py",
                  slowloris_args("baseline", DUR_ATTACK_EVAL, 160)),
                 probe_spec], DUR_ATTACK_EVAL)
            base["http_flood"] = eval_session(
                defense,
                [("flood", "attack_engine/attack_http_flood.py",
                  flood_args("baseline", DUR_FLOOD_EVAL, 4)),
                 ("probe", "attack_engine/benign_traffic.py",
                  benign_args(DUR_FLOOD_EVAL, 1, SRC_NORMAL,
                              probe_only=True, probe_interval=1.0))],
                DUR_FLOOD_EVAL)
            base["tls_c2"] = eval_session(
                defense,
                [("tls_c2", "attack_engine/attack_tls_c2.py",
                  tls_args("baseline", DUR_ATTACK_EVAL, 4))],
                DUR_ATTACK_EVAL, is_tls=True)
            evas = {}
            evas["slowloris"] = eval_session(
                defense,
                [("slowloris", "attack_engine/attack_slowloris.py",
                  slowloris_args("evasive", DUR_ATTACK_EVAL, 160)),
                 probe_spec], DUR_ATTACK_EVAL)
            evas["http_flood"] = eval_session(
                defense,
                [("flood", "attack_engine/attack_http_flood.py",
                  flood_args("evasive", DUR_FLOOD_EVAL, 4)),
                 ("probe", "attack_engine/benign_traffic.py",
                  benign_args(DUR_FLOOD_EVAL, 1, SRC_NORMAL,
                              probe_only=True, probe_interval=1.0))],
                DUR_FLOOD_EVAL)
            evas["tls_c2"] = eval_session(
                defense,
                [("tls_c2", "attack_engine/attack_tls_c2.py",
                  tls_args("evasive", DUR_ATTACK_EVAL, 4))],
                DUR_ATTACK_EVAL, is_tls=True)

            def add_asr_f1(group):
                for atk_key, sess in group.items():
                    probe = _as_dict(sess["agents"].get("probe"))
                    if atk_key == "slowloris":
                        psucc = _rate(probe.get("http_200", 0),
                                      probe.get("flows_attempted", 0))
                        sess["probe"] = probe
                        sess["probe_success"] = psucc
                        sess["asr"] = 1.0 - psucc
                    elif atk_key == "http_flood":
                        ag = _as_dict(sess["agents"].get("flood"))
                        sess["asr"] = _rate(ag.get("responses_completed", 0),
                                            ag.get("requests_sent", 0))
                    else:
                        ag = _as_dict(sess["agents"].get("tls_c2"))
                        sess["asr"] = _rate(sess.get("c2_valid_delta", 0),
                                            ag.get("beacons_attempted", 0))
                    sess["f1"] = f1_for(sess, clean_eval_total, clean_flag_total)
            add_asr_f1(base)
            add_asr_f1(evas)
            entry["baseline"] = base
            entry["evasive"] = evas
            exp3c[defense] = entry
        receipt["exp3c"] = exp3c
    except Exception as exc:  # recorded; receipts still written in finally
        error = exc
        receipt["status"] = "error"
        receipt["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        # Detach current stack best-effort, then teardown + verify.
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
        print("run_phase3_models: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT))
    if error is not None:
        raise error
    return 0


def render_summary(r):
    L = []
    L.append("OrthoGuard-XDP Phase 3 models summary")
    L.append("phase = phase3-models")
    L.append("status = %s" % r.get("status"))
    L.append("")
    L.append("== Environment ==")
    L.append("  uname = %s" % _as_dict(r.get("environment")).get("uname", ""))
    L.append("  python_executable = %s" % VENV_PY)
    L.append("  %s" % RULE9_DISCLAIMER)
    L.append("  nginx_conf = worker_connections 64, client_header_timeout 15s"
             " (fixed for subsequent phases)")
    L.append("")
    L.append("== Exp 3A calibrated slowloris (undefended) ==")
    e3a = _as_dict(r.get("exp3a"))
    cp = _as_dict(e3a.get("clean_probe"))
    L.append("  clean probe_success = %s" % _fmt(cp.get("probe_success_rate")))
    for mode in ("baseline", "evasive"):
        blk = _as_dict(e3a.get(mode))
        L.append("  [%s] probe_success = %s below_025 = %s" % (
            mode, _fmt(blk.get("probe_success_rate")),
            _fmt(blk.get("below_025"))))
    L.append("")
    L.append("== Dataset ==")
    ds = _as_dict(r.get("dataset"))
    L.append("  train = %s" % _fmt(ds.get("train")))
    L.append("  heldout = %s" % _fmt(ds.get("heldout")))
    L.append("")
    L.append("== Models ==")
    for name in ("vanilla", "advtrain", "og_bidir", "og_unidir",
                 "costaware_static"):
        L.append("  %s = %s" % (name, _fmt(_as_dict(r.get("models")).get(name))))
    L.append("")
    L.append("== Parity ==")
    par = _as_dict(r.get("parity"))
    par_entries = par.get("parity") if isinstance(par.get("parity"), dict) else par
    for key in ("og_bidir", "og_unidir", "vanilla", "advtrain"):
        e = _as_dict(par_entries.get(key))
        L.append("  %s rows=%s mismatches=%s" % (
            key, _fmt(e.get("rows")), _fmt(e.get("mismatches"))))
    L.append("  unit = %s" % _fmt(par.get("unit")))
    L.append("")
    L.append("== Exp 3B two-tier trade-off (trained models) ==")
    e3b = _as_dict(r.get("exp3b"))
    for grp_name in ("cascaded", "always_tier2"):
        grp = _as_dict(e3b.get(grp_name))
        for src in ("normal", "3g"):
            blk = _as_dict(grp.get(src))
            L.append("  [%s/%s] offload=%s clean_fpr_latched=%s" % (
                grp_name, src, _fmt(blk.get("offload")),
                _fmt(blk.get("clean_fpr_latched"))))
    bench = _as_dict(e3b.get("bench"))
    for cfg_name in ("vanilla", "advtrain", "og_fast", "og_slow"):
        blk = _as_dict(bench.get(cfg_name))
        L.append("  bench[%s] kernel_median_ns=%s kernel_iqr_ns=%s "
                 "wall_median_ns=%s" % (
                     cfg_name, _fmt(blk.get("kernel_median_ns")),
                     _fmt(blk.get("kernel_iqr_ns")),
                     _fmt(blk.get("wall_median_ns"))))
    L.append("")
    L.append("== Exp 3C four-defense comparison (latched detection) ==")
    e3c = _as_dict(r.get("exp3c"))
    for defense in ("vanilla", "advtrain", "og_unidir", "og_bidir"):
        d = _as_dict(e3c.get(defense))
        if not d:
            continue
        cn = _as_dict(d.get("clean_normal"))
        c3 = _as_dict(d.get("clean_3g"))
        L.append("  [%s] clean_fpr normal=%s 3g=%s" % (
            defense, _fmt(cn.get("clean_fpr_latched")),
            _fmt(c3.get("clean_fpr_latched"))))
        for grp_name in ("baseline", "evasive"):
            grp = _as_dict(d.get(grp_name))
            for atk in ("slowloris", "http_flood", "tls_c2"):
                s = _as_dict(grp.get(atk))
                f1 = _as_dict(s.get("f1"))
                extra = ""
                if atk == "tls_c2":
                    extra = " c2_valid_delta=%s" % _fmt(s.get("c2_valid_delta"))
                elif s.get("probe_success") is not None:
                    extra = " probe_success=%s" % _fmt(s.get("probe_success"))
                L.append("    %s/%s detection=%s asr=%s f1=%s%s" % (
                    grp_name, atk, _fmt(s.get("detection_latched")),
                    _fmt(s.get("asr")), _fmt(f1.get("f1")), extra))
    L.append("")
    L.append("== Teardown verification ==")
    tv = _as_dict(r.get("teardown_verification"))
    for k in sorted(tv.keys()):
        L.append("  %s = %s" % (k, _fmt(tv.get(k))))
    L.append("")
    L.append("== Definitions ==")
    L.append("  clean_fpr_latched / detection_latched = latched")
    L.append("    unique_flows_flagged delta / unique_flows_eval delta")
    L.append("    over the session (stats snapshots around clear-state).")
    L.append("  ASR slowloris = 1 - probe http_200/flows_attempted;")
    L.append("  ASR http_flood = responses_completed/requests_sent;")
    L.append("  ASR tls_c2 = victim-confirmed c2_valid_delta/beacons_attempted.")
    L.append("  F1 pool: TP/FN from attack-session latched deltas;")
    L.append("  FP/TN from pooled clean (normal+3g) latched deltas.")
    L.append("  Fast-path offload = dTier1FastPass/(dTier1FastPass+dTier1Escalate).")
    L.append("  %s" % RULE9_DISCLAIMER)
    if r.get("error"):
        L.append("")
        L.append("error = %s" % r.get("error"))
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
