#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7B dataplane verification (post-setup, WITH XDP).

Run AFTER testbed/setup_testbed.sh has created the testbed
(og_att / og_mid / og_vic, nginx + upload_sink + https-backend up)
and after the data-plane objects are built (data_plane/og_loader,
orthoguard_tier1.bpf.o, orthoguard_tier2.bpf.o,
orthoguard_egress_tc.bpf.o). This script attaches the v2 stack to
the victim host ONLY (og_vic / veth_vic: tier1 XDP ingress + tier2
tail call + egress TC), runs tests 7B-1..7B-5, always detaches in a
finally block (og-detach-host + tc-filter-gone check), and writes
docs/receipts/phase7b-dataplane-verify.json (top-level values are
dicts only) + phase7b-dataplane-summary.txt even when a test raises.
Exit 0 iff every test passes. Stdlib only; every subprocess, scope
poll, thread and socket wait is bounded by an explicit timeout.

CLI fidelity (verified against the files on disk at write time):
- og_loader og-attach-host <iface> <tier1_obj> <tier2_obj>
  <egress_obj> <pin_dir> [knobs] [--netns name]: the v2 knobs
  --tcp-action/--tls-action (0..4), --tls-port, --soft-rl-pps,
  --soft-rl-burst, --sticky-weight, --other-weight, --audit-mask,
  --quarantine-s, --subnet-rate, --subnet-burst, --unsol-ack and
  --syn-gate are parsed by og_parse_v2_knob (og_loader.c) in
  og-attach-host, og-attach AND og-set-config (the og-set-config
  usage string omits them, but the parser accepts them; verified
  in og_cmd_og_set_config). Legacy knobs used here:
  --enforce/--bidir/--ringbuf/--min-pkts/--tier1-model/
  --tier2-model/--tier2-threshold/--rate/--burst/--cooldown-ms.
  Attach JSON (stdout) is one object with per-program
  {"tier1","tier2","egress_tc"} verifier_processed_insns/
  jited_prog_len/xlated_prog_len/nr_prog_insns plus
  "tc_attached":true; verifier load-summary lines go to stderr.
- og-detach-host <iface> <pin_dir> [--netns name]: one JSON line
  {iface,pin_dir,tc_detached,tc_hook_destroyed,egress_prog_pin_found}.
- og-set-config <pin_dir> [knobs]: silent, rc 0 on success.
- og-stats <pin_dir>: one JSON object; keys are the og_metrics
  field names in contract order (rx_pkts ... egress_reply_updates,
  incl. ipv6_pkts, syn_stateless_passed, unsolicited_ack_filtered,
  subnet_rl_dropped, active_teardown_rst_injected,
  soft_rl_throttled, fast_path_cache_hits, probabilistic_audits,
  ringbuf_emitted, ringbuf_reserve_failed, tier2_drop, ...).
- og-dump-flows <pin_dir> <out_csv> --table flow: CSV header
  family,proto,src_ip,src_port,dst_ip,dst_port,...,epoch_id,...,
  handshake_rtt_us,...,action_taken,...,win_srv_pkts,win_srv_bytes
  (ports are host-order integers; flows are keyed client->server).
- og-bench <tier1_obj> <tier2_obj> [--tier1-model csv]
  [--tier2-model csv] [--repeats N]: JSON with tier1/tier2
  per-program verifier counts. Legacy bench <obj> [--repeats N]:
  JSON with verifier_processed_insns for single objects
  (vanilla/noop).
- benign_traffic.py --probe-only: --target/--source-ip/--duration/
  --probe-interval/--seed/--output; result keys flows_attempted,
  flows_completed, http_200, errors (probe GET / via http.client;
  its /nginx_status scrape finds no such location in
  testbed/nginx_victim.conf, so this script measures established
  :8080 sockets with `ss` in og_vic instead, per the brief).
- attack_tls_c2.py: --transport {raw-tls,https-c2} --clients
  --duration --target --port --sni --source-ip --padding-bytes -k
  --output. For https-c2 against c2.victim.local:8443 this script
  passes --target 10.10.2.2 --port 8443 --sni c2.victim.local
  (the same nginx Server-B endpoint by SNI; the name itself does
  not resolve inside og_att).
- attack_slowloris.py: --conns --duration --target --port
  --source-ip --mode baseline (default).

Deterministic test models (PRIMARY route; generated at runtime
under /tmp/og_testbed/models7b/, no fallback was needed: the
tier1 format node_id,feature_id,is_leaf,leaf_class,left_child,
right_child,threshold and the tier2 format expert_id,node_id,
feature_id,is_leaf,leaf_class,leaf_score,left_child,right_child,
threshold are fully determined by og_parse_tier1_csv /
og_parse_tier2_csv, and the walk semantics by og_tier1_step /
orthoguard_tier2: leaf_class 0=clear-benign, 1=clear-attack,
2=uncertain-escalate (tier1); feature <= threshold -> left_child;
tier2 leaf_score in [-100,100], attack iff the 30/10-weighted
consensus norm_score >= tier2_vote_threshold 0; all three experts
identical, so norm_score is +/-1000).
Feature indices are the og_common.h v2 contract (0 win_bytes,
1 ewma_pkt_len, 2 win_min_pkt_len, 3 win_max, 4 span, 5 small_cnt,
6 win_pkts, 7 duration_us, 8 ewma_iat, 9 min_iat, 10 max_iat,
11 iat_span, 12 handshake_rtt, 13 psh, 14 ack, 15 srv_pkts,
16 srv_bytes, 17 asym).
Tier1 (4 nodes): leaf0 clear when ewma_pkt_len > 200 or the
window duration is <= 500 ms; escalate (leaf2) small-packet
flows older than 500 ms. Tier2 experts (identical, 8 nodes):
-100 benign when duration <= 200 ms or win_srv_bytes >= 65536;
+100 attack for server-ACK-only windows (win_srv_bytes <= 600
with >=3 server ACK packets: slowloris/RUDY), data-dribbling
windows (win_srv_bytes > 4096: slow-read/https-c2), or ACK-
dominated windows (win_psh_cnt <= 2 and win_pkts >= 16);
keep-alive benign GET windows (sparse, PSH-backed,
600 < win_srv_bytes <= 4096) stay benign. NOTE
win_srv_pkts counts pure server ACKs, so it is deliberately not
used as a no-reply signal. This is a deterministic TEST oracle
for kernel-path verification, not a production detector
(Wave 3 trains the real model).
--min-pkts 3 (loader flag; evaluates from the first data packet,
which the benign branches above pass and slowloris-line packets
fail). Epoch/cache behaviour (epoch_id++ at win_pkts>32 rollover,
fast-path cache with audit mask 31) is exercised by 7B-5a/5c.

Tests:
  7B-1 single-host dual-stack: attach only og_vic/veth_vic
       (og_mid/og_att show no xdp), IPv4 curls + IPv6 -k https
       curl, og-stats egress/ipv6 deltas, dump-flows
       win_srv_*/handshake_rtt_us on the v4 and v6 flows.
  7B-2 RST teardown decisive: tcp-action HARD_DROP(1) then
       ACTIVE_TEARDOWN(2) (og-set-config between; fresh flows
       per attack) x slowhttptest slowloris/RUDY/slow-read with
       concurrent benign --probe-only; probe_success = http_200/
       flows_attempted; ss established-:8080 max in og_vic;
       RST checksum recompute (stdlib pcap parse) during the
       slowloris teardown attack. Pass iff every teardown probe
       >= 0.80 and every captured RST checksum valid (hard-drop
       contrast is recorded, not gating, per the brief).
  7B-3 soft rate limit on :8443 (tls-action 3, soft pps 10):
       benign https curl 200 before/after https-c2, short SSE
       curl recorded; pass iff soft_rl_throttled delta > 0,
       rst_injected delta == 0 and the post-attack benign curl
       returns 200 with rc 0.
  7B-4 stateless anti-flood: 20 tracked keep-alive conns from
       og_att (same-file worker re-executed inside og_att,
       refreshed every 4 s so nginx keepalive_timeout 10 s does
       not close them across the 18 s flood window), hping3
       SYN/ACK/UDP --rand-source floods 6 s each, conns still
       answer afterwards; flow-count delta from dump-flows.
  7B-5 (a) delayed mimicry drip on a keep-alive conn (epoch>=1
       in dump + rst/tier2_drop delta), (b) ringbuf token bucket
       in SHADOW (tcp-action 4, rate 100 burst 16 cooldown 0)
       under attack_slowloris 160 conns/5 s with per-second
       og-stats sampling, (c) epoch fast-path cache + audits on a
       fresh 256 KiB download (audit mask 31), (d) verifier
       snapshot: attach JSON counts for tier1/tier2/egress_tc,
       legacy bench counts for vanilla/noop, og-bench baseline.

Environment honesty (Rule 9): this runs under WSL2 with veth/NetNS
and generic SKB-mode XDP on veth_vic; no native-XDP or line-rate
claim is made from these results. Runtime budget < ~8 min.
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = Path(__file__).resolve()
VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PY = VENV_PY if os.path.exists(VENV_PY) else sys.executable

LOADER = REPO / "data_plane" / "og_loader"
T1_OBJ = REPO / "data_plane" / "orthoguard_tier1.bpf.o"
T2_OBJ = REPO / "data_plane" / "orthoguard_tier2.bpf.o"
EG_OBJ = REPO / "data_plane" / "orthoguard_egress_tc.bpf.o"
VANILLA_OBJ = REPO / "data_plane" / "vanilla_xdp.bpf.o"
NOOP_OBJ = REPO / "data_plane" / "xdp_pass_noop.bpf.o"
BENIGN = REPO / "attack_engine" / "benign_traffic.py"
SLOWLORIS = REPO / "attack_engine" / "attack_slowloris.py"
TLS_C2 = REPO / "attack_engine" / "attack_tls_c2.py"

PIN_DIR = "/sys/fs/bpf/og_host"
MODEL_DIR = Path("/tmp/og_testbed/models7b")
T1_CSV = MODEL_DIR / "tier1_7b.csv"
T2_CSV = MODEL_DIR / "tier2_7b.csv"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7b-dataplane-verify.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7b-dataplane-summary.txt"

ATT = "og_att"
MID = "og_mid"
VIC = "og_vic"
VIC_IF = "veth_vic"
ATT_IP = "10.10.1.2"
ATT6 = "fd00:10:1::2"
VIC_IP = "10.10.2.2"
VIC6 = "fd00:10:2::2"

RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with generic SKB-mode XDP+TC on veth_vic in og_vic; "
    "no line-rate or native-XDP claim is made from these results."
)

_NS_PREFIX = {}
_NS_METHOD = {}
_BG = []
_STATE = {"attach": None, "stats0": {}, "attach_ok": False}

# ---------------------------------------------------------------- models
# Tier1 rows: node_id, feature_id, is_leaf, leaf_class, left, right, thr.
# Semantics: feat <= thr -> left_child, else right_child.
# leaf_class: 0 clear benign, 2 escalate to tier2.
TIER1_NODES = [
    (0, 1, 0, 0, 1, 3, 200),         # ewma<=200 -> 1 else 3
    (1, 7, 0, 0, 2, 4, 500000),      # dur<=500ms -> leaf0 else 4
    (2, 0, 1, 0, 0, 0, 0),           # leaf0 clear benign
    (3, 7, 0, 0, 2, 4, 500000),      # dur<=500ms -> leaf0 else 4
    (4, 0, 1, 2, 0, 0, 0),           # leaf2 escalate to tier2
]
# Tier2 per-expert rows: node_id, feature_id, is_leaf, leaf_class,
# leaf_score, left, right, threshold. Identical for experts 0,1,2.
TIER2_TEMPLATE = [
    (0, 7, 0, 0, 0, 8, 1, 200000),     # duration_us <=200ms -> benign else 1
    (1, 16, 0, 0, 0, 2, 8, 65535),     # srv_bytes<=65535 -> 2 else benign
    (2, 16, 0, 0, 0, 3, 4, 600),       # srv_bytes<=600 -> 3 else 4
    (3, 15, 0, 0, 0, 6, 5, 2),         # srv_pkts<=2 -> 6 else attack
    (4, 16, 0, 0, 0, 10, 9, 4096),     # srv_bytes>4096 -> 9 else 10
    (10, 15, 0, 0, 0, 6, 5, 5),       # srv_pkts<=5 -> 6 else attack
    (5, 0, 1, 1, 100, 0, 0, 0),        # attack leaf
    (6, 13, 0, 0, 0, 7, 8, 2),         # win_psh_cnt<=2 -> 7 else benign
    (7, 6, 0, 0, 0, 8, 5, 15),         # win_pkts<=15 -> benign else attack
    (8, 0, 1, 0, -100, 0, 0, 0),       # benign leaf
    (9, 6, 0, 0, 0, 8, 5, 15),         # win_pkts<=15 -> benign else attack
]


def _tier1_csv_text():
    lines = ["node_id,feature_id,is_leaf,leaf_class,left_child,right_child,threshold"]
    for n in TIER1_NODES:
        lines.append(",".join(str(v) for v in n))
    return "\n".join(lines) + "\n"


def _tier2_csv_text():
    lines = ["expert_id,node_id,feature_id,is_leaf,leaf_class,leaf_score,"
             "left_child,right_child,threshold"]
    for expert in range(3):
        for t in TIER2_TEMPLATE:
            row = (expert,) + t
            lines.append(",".join(str(v) for v in row))
    return "\n".join(lines) + "\n"


def generate_models():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    t1_text = _tier1_csv_text()
    t2_text = _tier2_csv_text()
    T1_CSV.write_text(t1_text, encoding="utf-8", newline="\n")
    T2_CSV.write_text(t2_text, encoding="utf-8", newline="\n")
    return {
        "route": "primary",
        "fallback_used": False,
        "fallback_reason": ("not needed: og_parse_tier1_csv/"
                            "og_parse_tier2_csv formats and the BPF walk "
                            "semantics (og_tier1_step, tier2 <= left) were "
                            "fully determined from the loader/BPF sources"),
        "tier1_path": str(T1_CSV),
        "tier2_path": str(T2_CSV),
        "tier1_nodes": len(TIER1_NODES),
        "tier2_nodes_per_expert": len(TIER2_TEMPLATE),
        "tier2_nodes_total": 3 * len(TIER2_TEMPLATE),
        "sha256_tier1": hashlib.sha256(t1_text.encode("utf-8")).hexdigest(),
        "sha256_tier2": hashlib.sha256(t2_text.encode("utf-8")).hexdigest(),
        "min_pkts_at_attach": 3,
        "tier2_threshold": 0,
        "sticky_weight": 30,
        "other_weight": 10,
        "design": {
            "walk": "feat <= threshold -> left_child (og_tier1_step / tier2)",
            "tier1_leaf0": ("ewma_pkt_len>200, or window duration<=500ms"),
            "tier1_leaf2": ("ewma_pkt_len<=200 and window duration>500ms "
                            "escalates to tier2"),
            "tier2_attack_+100": ("duration>200ms and win_srv_bytes<65536 and "
                                  "((win_srv_bytes<=600 and win_srv_pkts>=3) "
                                  "or (win_srv_bytes>4096 and win_pkts>=16) "
                                  "or (win_psh_cnt<=2 and win_pkts>=16))"),
            "tier2_benign_-100": ("duration<=200ms, or >=65536 server bytes, "
                                  "or sparse PSH-backed windows with "
                                  "600<srv_bytes<=4096 (keep-alive GETs)"),
        },
    }


# ---------------------------------------------------------------- helpers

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
        return json.dumps(v, sort_keys=True)[:600]
    return str(v)[:600]


def _tail(text, n=2000):
    return (text or "")[-n:]


def _timeout_text(v):
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="ignore")
    return str(v)


def parse_json_lastline(text):
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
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


def _trim_obj(obj, depth=0):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(v, list):
                out[k] = {"_list_len": len(v),
                          "first": _trim_obj(v[0], depth + 1) if v else None}
            elif isinstance(v, dict):
                out[k] = _trim_obj(v, depth + 1) if depth < 2 else {"_dict": True}
            else:
                out[k] = v
        return out
    return obj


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
        method = "nsenter -t %d -n" % pid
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
        method = ("nsenter --net=%s (fallback: no pid found in %s)"
                  % (nsfile, ns))
    _NS_PREFIX[ns] = prefix
    _NS_METHOD[ns] = method
    return list(prefix)


def run_capture(cmd, ns=None, timeout=120, workdir=None):
    full = ns_prefix(ns) + [str(c) for c in cmd]
    try:
        res = subprocess.run(full, capture_output=True, text=True,
                             timeout=timeout, cwd=workdir)
        return {"rc": int(res.returncode), "stdout": res.stdout or "",
                "stderr": res.stderr or "", "timeout": False,
                "argv": full}
    except subprocess.TimeoutExpired as exc:
        return {"rc": None, "stdout": _timeout_text(exc.stdout),
                "stderr": _timeout_text(exc.stderr), "timeout": True,
                "argv": full}


def _record_cmd(cap):
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"], 500),
            "stderr_tail": _tail(cap["stderr"], 1000)}


def _close_files(handle):
    for fh in handle.get("_files", []):
        try:
            fh.close()
        except Exception:
            pass
    handle["_files"] = []


def start_bg(cmd, ns=None, stdout_path=None, stderr_path=None, cwd=None,
             tag="bg"):
    full = ns_prefix(ns) + [str(c) for c in cmd]
    handles = []
    out_fh = subprocess.PIPE
    err_fh = subprocess.PIPE
    if stdout_path:
        Path(stdout_path).parent.mkdir(parents=True, exist_ok=True)
        out_fh = open(stdout_path, "w", encoding="utf-8", newline="\n")
        handles.append(out_fh)
    if stderr_path:
        Path(stderr_path).parent.mkdir(parents=True, exist_ok=True)
        err_fh = open(stderr_path, "w", encoding="utf-8", newline="\n")
        handles.append(err_fh)
    proc = subprocess.Popen(full, stdout=out_fh, stderr=err_fh,
                            text=True, cwd=cwd, start_new_session=True)
    handle = {"proc": proc, "cmd": full, "tag": tag,
              "stdout_path": stdout_path, "stderr_path": stderr_path,
              "_files": handles}
    _BG.append(handle)
    return handle


def stop_bg(handle, timeout=10):
    proc = handle["proc"]
    if proc.poll() is not None:
        _close_files(handle)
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
    _close_files(handle)
    return rc


def wait_bg(handle, timeout=60):
    proc = handle["proc"]
    try:
        rc = proc.wait(timeout=float(timeout))
    except subprocess.TimeoutExpired:
        rc = stop_bg(handle, timeout=10)
        return {"rc": rc, "timeout": True}
    _close_files(handle)
    return {"rc": rc, "timeout": False}


def cleanup_all_bg():
    for handle in reversed(list(_BG)):
        try:
            if handle["proc"].poll() is None:
                stop_bg(handle, timeout=5)
        except Exception:
            pass


def _read_text_file(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _tool_first_line(name, extra_args):
    path = shutil.which(name)
    if not path:
        return {"path": None, "first_line": None, "rc": None}
    cap = run_capture([name] + list(extra_args), timeout=10)
    first = None
    for src in (cap["stdout"], cap["stderr"]):
        for line in (src or "").splitlines():
            if line.strip():
                first = line.strip()
                break
        if first:
            break
    return {"path": path, "first_line": first, "rc": cap["rc"]}


def _unlink_quiet(path):
    try:
        Path(path).unlink()
    except OSError:
        pass


# ---------------------------------------------------------------- loader IO

def loader_cap(args, timeout=30):
    return run_capture([str(LOADER)] + [str(a) for a in args],
                       timeout=timeout)


def get_stats():
    cap = loader_cap(["og-stats", PIN_DIR], timeout=30)
    parsed = _parse_json_maybe(cap["stdout"]) if cap["stdout"] else {}
    if "_parse_error" in parsed:
        rec = {"argv": cap["argv"], "rc": cap["rc"],
               "timeout": cap["timeout"], "parse_error": parsed["_parse_error"],
               "stderr_tail": _tail(cap["stderr"], 500)}
        return {}, rec
    rec = {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"]}
    return parsed, rec


def _delta(before, after, key):
    return (_as_int((after or {}).get(key), 0)
            - _as_int((before or {}).get(key), 0))


def loader_set_config(extra_args):
    argv = [str(LOADER), "og-set-config", PIN_DIR] + [str(a) for a in extra_args]
    cap = run_capture(argv, timeout=30)
    return {"argv": argv, "rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"], 300),
            "stderr_tail": _tail(cap["stderr"], 800)}


def dump_flows(tag):
    out_path = str(MODEL_DIR / ("dump_%s.csv" % tag))
    argv = [str(LOADER), "og-dump-flows", PIN_DIR, out_path,
            "--table", "flow"]
    cap = run_capture(argv, timeout=60)
    rows = []
    header = []
    p = Path(out_path)
    if cap["rc"] == 0 and p.exists():
        with p.open(newline="", encoding="utf-8", errors="replace") as fh:
            rdr = csv.DictReader(fh)
            header = rdr.fieldnames or []
            for r in rdr:
                rows.append(dict(r))
    rec = {"path": out_path, "argv": argv, "rc": cap["rc"],
           "timeout": cap["timeout"],
           "stderr_tail": _tail(cap["stderr"], 800),
           "header": header, "row_count": len(rows)}
    return rec, rows


def _row_int(row, col, default=0):
    if not row:
        return default
    return _as_int(row.get(col), default)


def _ip_eq(a, b):
    try:
        return ipaddress.ip_address(str(a)) == ipaddress.ip_address(str(b))
    except ValueError:
        return str(a) == str(b)


def find_flow(rows, src_ip, dst_ip, dst_port, src_port=None, prefer=None):
    cands = []
    for r in rows or []:
        if (_ip_eq(r.get("src_ip"), src_ip) and _ip_eq(r.get("dst_ip"), dst_ip)
                and _row_int(r, "dst_port", -1) == int(dst_port)):
            if src_port is not None and _row_int(r, "src_port", -1) != int(src_port):
                continue
            cands.append(r)
    if not cands:
        return None
    if prefer == "pkt_count":
        return max(cands, key=lambda r: (_row_int(r, "pkt_count"),
                                         _row_int(r, "win_srv_bytes")))
    return max(cands, key=lambda r: (_row_int(r, "win_srv_bytes"),
                                     _row_int(r, "srv_bytes"),
                                     _row_int(r, "pkt_count")))


def _flow_check(row):
    if row is None:
        return {"found": False, "win_srv_pkts": None, "win_srv_bytes": None,
                "handshake_rtt_us": None, "ok": False, "row": None}
    ok = (_row_int(row, "win_srv_pkts") > 0
          and _row_int(row, "win_srv_bytes") > 0
          and _row_int(row, "handshake_rtt_us") > 0)
    return {"found": True,
            "win_srv_pkts": _row_int(row, "win_srv_pkts"),
            "win_srv_bytes": _row_int(row, "win_srv_bytes"),
            "handshake_rtt_us": _row_int(row, "handshake_rtt_us"),
            "ok": bool(ok), "row": row}


def _ss_established_8080():
    cap = run_capture(["ss", "-tn", "state", "established", "sport", "=",
                       ":8080"], ns=VIC, timeout=10)
    lines = [ln for ln in (cap["stdout"] or "").splitlines() if ln.strip()]
    if lines and lines[0].startswith("State"):
        count = max(0, len(lines) - 1)
    else:
        count = len(lines)
    return count, {"rc": cap["rc"], "timeout": cap["timeout"],
                   "stdout_tail": _tail(cap["stdout"], 400)}


def _ss_sampler(stop_evt, out_list):
    while not stop_evt.is_set():
        try:
            cnt, _rec = _ss_established_8080()
            out_list.append(int(cnt))
        except Exception:
            out_list.append(-1)
        stop_evt.wait(1.0)


# ---------------------------------------------------------------- pcap RST

def _csum16(data):
    if len(data) % 2:
        data = data + b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
        s &= 0xFFFFFFFF
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def _tcp_csum_ok(src, dst, seg):
    if len(src) == 4:
        pseudo = src + dst + struct.pack("!BBH", 0, 6, len(seg))
    else:
        pseudo = src + dst + struct.pack("!I3xB", len(seg), 6)
    total = _csum16(pseudo) + _csum16(seg)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def _frame_rst_csum(frame, linktype):
    off = 0
    if linktype == 1:  # EN10MB
        if len(frame) < 14:
            raise ValueError("short eth frame")
        ethertype = struct.unpack("!H", frame[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88A8):
            if len(frame) < off + 4:
                raise ValueError("short vlan frame")
            ethertype = struct.unpack("!H", frame[off + 2:off + 4])[0]
            off += 4
    elif linktype == 113:  # Linux SLL
        if len(frame) < 16:
            raise ValueError("short sll frame")
        ethertype = struct.unpack("!H", frame[14:16])[0]
        off = 16
    elif linktype == 276:  # Linux SLL2
        if len(frame) < 20:
            raise ValueError("short sll2 frame")
        ethertype = struct.unpack("!H", frame[0:2])[0]
        off = 20
    else:
        raise ValueError("unsupported linktype %d" % linktype)
    if ethertype not in (0x0800, 0x86DD):
        return None, None
    if len(frame) < off + 1:
        raise ValueError("short ip frame")
    version = frame[off] >> 4
    if version == 4:
        if len(frame) < off + 20:
            raise ValueError("short ipv4 frame")
        ihl = (frame[off] & 0x0F) * 4
        if frame[off + 9] != 6:
            return None, None
        total_len = struct.unpack("!H", frame[off + 2:off + 4])[0]
        tcp_off = off + ihl
        seg_end = off + total_len
        src = frame[off + 12:off + 16]
        dst = frame[off + 16:off + 20]
    elif version == 6:
        if len(frame) < off + 40:
            raise ValueError("short ipv6 frame")
        if frame[off + 6] != 6:
            return None, None
        payload_len = struct.unpack("!H", frame[off + 4:off + 6])[0]
        tcp_off = off + 40
        seg_end = tcp_off + payload_len
        src = frame[off + 8:off + 24]
        dst = frame[off + 24:off + 40]
    else:
        return None, None
    seg = frame[tcp_off:seg_end]
    if len(seg) < 20:
        return None, None
    is_rst = bool(seg[13] & 0x04)
    if not is_rst:
        return False, None
    return True, _tcp_csum_ok(src, dst, seg)


def parse_pcap_rst(path):
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("pcap too short")
    magic = struct.unpack("<I", data[:4])[0]
    if magic == 0xA1B2C3D4 or magic == 0xA1B23C4D:
        endian = "<"
    elif magic == 0xD4C3B2A1 or magic == 0x4D3CB2A1:
        endian = ">"
    else:
        raise ValueError("bad pcap magic %08x" % magic)
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    total = 0
    rst_frames = 0
    rst_valid = 0
    parse_errors = 0
    while off + 16 <= len(data):
        _ts_sec, _ts_usec, incl, _orig = struct.unpack(
            endian + "IIII", data[off:off + 16])
        off += 16
        if incl > len(data) - off:
            parse_errors += 1
            break
        frame = data[off:off + incl]
        off += incl
        total += 1
        try:
            is_rst, ok = _frame_rst_csum(frame, linktype)
        except Exception:
            parse_errors += 1
            continue
        if is_rst:
            rst_frames += 1
            if ok:
                rst_valid += 1
    return {"linktype": int(linktype), "frames_total": int(total),
            "rst_frames": int(rst_frames),
            "rst_checksum_valid": int(rst_valid),
            "parse_errors": int(parse_errors),
            "all_rst_valid": bool(rst_frames > 0 and rst_valid == rst_frames)}


# ---------------------------------------------------------------- workers
# Same-file worker modes re-executed inside og_att (phase7a pattern):
# the HTTP client must run in the attacker netns (source 10.10.1.2).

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
        parts = lines[0].split()
        if len(parts) >= 2:
            try:
                status = int(parts[1])
            except ValueError:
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


def _tls_slow_worker(argv):
    p = argparse.ArgumentParser(description="tls slow-drip worker (og_att)")
    p.add_argument("--host", default=VIC_IP)
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--sni", default="www.victim.local")
    p.add_argument("--conns", type=int, default=4)
    p.add_argument("--duration", type=float, default=12.0)
    p.add_argument("--output", default=None)
    args = p.parse_args(argv)
    import ssl as _ssl
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE
    socks = []
    errors = 0
    sent = 0
    try:
        for _i in range(int(args.conns)):
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(10.0)
            raw.connect((args.host, int(args.port)))
            ss = ctx.wrap_socket(raw, server_hostname=args.sni)
            ss.sendall(("GET / HTTP/1.1\r\nHost: %s\r\n" % args.sni).encode())
            sent += 1
            socks.append(ss)
    except Exception:
        errors += 1
    deadline = time.monotonic() + float(args.duration)
    while time.monotonic() < deadline and socks:
        for ss in list(socks):
            try:
                ss.sendall(b"X-a: b\r\n")
                sent += 1
            except Exception:
                errors += 1
                try:
                    ss.close()
                except Exception:
                    pass
                socks.remove(ss)
        time.sleep(0.15)
    result = {"conns_opened": int(args.conns), "alive_at_end": len(socks),
              "lines_sent": int(sent), "errors": int(errors)}
    if args.output:
        try:
            Path(args.output).write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
        except OSError:
            pass
    print(json.dumps(result, sort_keys=True), flush=True)
    for ss in socks:
        try:
            ss.close()
        except Exception:
            pass
    return 0


def _tracked_worker(argv):
    p = argparse.ArgumentParser(description="tracked-conns worker (og_att)")
    p.add_argument("--ready", required=True)
    p.add_argument("--go", required=True)
    p.add_argument("--result", required=True)
    p.add_argument("--count", type=int, default=20)
    p.add_argument("--host", default=VIC_IP)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--source-ip", default=ATT_IP)
    p.add_argument("--path", default="/api/small")
    p.add_argument("--refresh-s", type=float, default=4.0)
    p.add_argument("--wait-timeout", type=float, default=150.0)
    args = p.parse_args(argv)
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n"
           % (args.path, args.host)).encode("ascii")
    socks = []
    first_statuses = []
    error = None
    try:
        for _i in range(int(args.count)):
            last_exc = None
            for _attempt in range(2):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(10.0)
                try:
                    s.bind((args.source_ip, 0))
                    s.connect((args.host, int(args.port)))
                    s.sendall(req)
                    st, _body = _read_http_response(s, timeout=10.0)
                    first_statuses.append(st)
                    socks.append(s)
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    try:
                        s.close()
                    except Exception:
                        pass
                    time.sleep(1.0)
            if last_exc is not None:
                raise last_exc
    except Exception as exc:  # record, still report what we have
        error = "%s: %s" % (type(exc).__name__, exc)
    ports = []
    for s in socks:
        try:
            ports.append(int(s.getsockname()[1]))
        except OSError:
            ports.append(None)
    ready = {"count": len(socks), "ports": ports,
             "first_statuses": first_statuses, "error": error}
    try:
        Path(args.ready).write_text(json.dumps(ready, sort_keys=True),
                                    encoding="utf-8")
    except OSError:
        pass
    print(json.dumps({"ready": ready}, sort_keys=True), flush=True)
    deadline = time.monotonic() + float(args.wait_timeout)
    refreshes = 0
    refresh_ok = 0
    refresh_fail = 0
    last_refresh = time.monotonic()
    while time.monotonic() < deadline and not Path(args.go).exists():
        now = time.monotonic()
        if socks and now - last_refresh >= float(args.refresh_s):
            refreshes += 1
            for s in socks:
                try:
                    s.sendall(req)
                    st, _b = _read_http_response(s, timeout=5.0)
                    if st == 200:
                        refresh_ok += 1
                    else:
                        refresh_fail += 1
                except Exception:
                    refresh_fail += 1
            last_refresh = time.monotonic()
        time.sleep(0.2)
    alive = 0
    final_statuses = []
    for s in socks:
        st = None
        try:
            s.sendall(req)
            st, _b = _read_http_response(s, timeout=2.0)
            if st == 200:
                alive += 1
        except Exception:
            st = None
        final_statuses.append(st)
    result = {"count": len(socks), "alive": int(alive), "ports": ports,
              "first_statuses": first_statuses,
              "final_statuses": final_statuses,
              "refreshes": int(refreshes), "refresh_ok": int(refresh_ok),
              "refresh_fail": int(refresh_fail), "setup_error": error,
              "go_seen": bool(Path(args.go).exists())}
    try:
        Path(args.result).write_text(json.dumps(result, sort_keys=True),
                                     encoding="utf-8")
    except OSError:
        pass
    print(json.dumps(result, sort_keys=True), flush=True)
    for s in socks:
        try:
            s.close()
        except OSError:
            pass
    return 0 if alive == len(socks) and socks else 1


def _mimicry_worker(argv):
    p = argparse.ArgumentParser(description="mimicry worker (og_att)")
    p.add_argument("--host", default=VIC_IP)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--source-ip", default=ATT_IP)
    p.add_argument("--path", default="/api/small")
    p.add_argument("--gets", type=int, default=35)
    p.add_argument("--drip-bytes", type=int, default=6)
    p.add_argument("--drip-delay", type=float, default=0.7)
    args = p.parse_args(argv)
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n"
           % (args.path, args.host)).encode("ascii")
    result = {"src_port": None, "gets_completed": 0, "gets_failed": 0,
              "clean_statuses_tail": [], "drip_outcomes": [],
              "outcome": "not_run", "outcome_bytes": 0, "error": None}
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
                result["drip_outcomes"].append(
                    "send_error:%s" % type(exc).__name__)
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


# ---------------------------------------------------------------- tests

def _attach_required(rec):
    if not _STATE.get("attach_ok"):
        rec["error"] = ("attach did not succeed (see receipt attach); "
                        "test not evaluable")
        return False
    return True


def test_7b1():
    rec = {"attach_tc_attached": None, "single_host": {}, "curls": {},
           "stats": {}, "flows": {}}
    att = _STATE.get("attach") or {}
    att_json = att.get("json") or {}
    rec["attach_tc_attached"] = att_json.get("tc_attached")
    rec["attach_rc"] = att.get("rc")
    if not _attach_required(rec):
        rec["pass"] = False
        return rec
    # Single-host: no XDP on og_mid/og_att endpoints; positive control og_vic.
    for label, ns, dev in (("og_mid", MID, "veth_wan"),
                           ("og_att", ATT, "veth_att"),
                           ("og_vic_control", VIC, VIC_IF)):
        cap = run_capture(["ip", "-details", "link", "show", "dev", dev],
                          ns=ns, timeout=15)
        out = (cap["stdout"] or "") + "\n" + (cap["stderr"] or "")
        rec["single_host"][label] = {
            "ns": ns, "dev": dev, "rc": cap["rc"], "timeout": cap["timeout"],
            "has_xdp_section": bool(re.search(r"\bxdp\b[^\n]*prog|prog[^\n]*\bxdp\b",
                                              out, re.I) or "\nxdp" in out.lower()
                                    or " xdp:" in out.lower()),
            "stdout_tail": _tail(cap["stdout"], 1200),
            "stderr_tail": _tail(cap["stderr"], 400)}
    stats0 = _STATE.get("stats0") or {}
    curl_specs = [
        ("v4_small", ["curl", "-sS", "--max-time", "10", "-o", "/dev/null",
                      "-w", "%{http_code} %{size_download}",
                      "http://%s:8080/api/small" % VIC_IP]),
        ("v4_large", ["curl", "-sS", "--max-time", "15", "-o", "/dev/null",
                      "-w", "%{http_code} %{size_download}",
                      "http://%s:8080/assets/large.bin" % VIC_IP]),
        ("v6_https_small", ["curl", "-6", "-k", "-sS", "--max-time", "10",
                            "-o", "/dev/null", "-w",
                            "%{http_code} %{size_download}",
                            "https://[%s]:8443/api/small" % VIC6]),
    ]
    curl_ok = True
    for name, argv in curl_specs:
        cap = run_capture(argv, ns=ATT, timeout=25)
        text = (cap["stdout"] or "").strip()
        parts = text.split()
        code = parts[0] if parts else None
        size = _as_int(parts[1], None) if len(parts) > 1 else None
        ok = bool(cap["rc"] == 0 and code == "200")
        if name == "v4_large":
            ok = bool(ok and size == 262144)
        curl_ok = bool(curl_ok and ok)
        rec["curls"][name] = {"argv": cap["argv"], "rc": cap["rc"],
                              "timeout": cap["timeout"], "http_code": code,
                              "size_download": size, "ok": ok,
                              "stderr_tail": _tail(cap["stderr"], 400)}
    stats1, stats1_rec = get_stats()
    rec["stats"] = {
        "baseline_error": stats0.get("_parse_error"),
        "egress_reply_updates_delta": _delta(stats0, stats1,
                                             "egress_reply_updates"),
        "egress_reply_updates_after": _as_int(stats1.get("egress_reply_updates"), 0),
        "ipv6_pkts_delta": _delta(stats0, stats1, "ipv6_pkts"),
        "ipv6_pkts_after": _as_int(stats1.get("ipv6_pkts"), 0),
        "stats_cmd": stats1_rec,
    }
    dump_rec, rows = dump_flows("7b1")
    rec["flows"]["dump"] = {k: dump_rec[k] for k in
                            ("path", "rc", "row_count", "header")}
    v4 = find_flow(rows, ATT_IP, VIC_IP, 8080)
    v6 = (find_flow(rows, ATT6, VIC6, 8443)
          or find_flow(rows, "fd00:10:1::3", VIC6, 8443))
    rec["flows"]["v4"] = _flow_check(v4)
    rec["flows"]["v6"] = _flow_check(v6)
    no_xdp_elsewhere = (
        not rec["single_host"]["og_mid"]["has_xdp_section"]
        and not rec["single_host"]["og_att"]["has_xdp_section"])
    rec["criteria"] = {
        "attach_rc0_and_tc_attached": bool(att.get("rc") == 0
                                           and att_json.get("tc_attached") is True),
        "no_xdp_og_mid_og_att": bool(no_xdp_elsewhere),
        "xdp_present_og_vic_control": bool(
            rec["single_host"]["og_vic_control"]["has_xdp_section"]),
        "curls_ok": bool(curl_ok),
        "egress_reply_updates_gt0": bool(
            rec["stats"]["egress_reply_updates_delta"] > 0),
        "ipv6_pkts_gt0": bool(rec["stats"]["ipv6_pkts_delta"] > 0),
        "v4_flow_ok": bool(rec["flows"]["v4"]["ok"]),
        "v6_flow_ok": bool(rec["flows"]["v6"]["ok"]),
    }
    rec["pass"] = bool(all(rec["criteria"].values()))
    return rec


def _run_probe_and_attack(mode_name, mode_action, attack_name, attack_argv,
                          capture_rst):
    out = {"mode": mode_name, "tcp_action": mode_action,
           "attack": attack_name, "argv": attack_argv}
    stats_before, _sb = get_stats()
    ss_stop = threading.Event()
    ss_samples = []
    ss_thread = threading.Thread(target=_ss_sampler,
                                 args=(ss_stop, ss_samples), daemon=True)
    ss_thread.start()
    probe_out = "/tmp/og_testbed/7b2_probe_%s_%s.json" % (mode_name, attack_name)
    probe_stdout = "/tmp/og_testbed/7b2_probe_%s_%s.out" % (mode_name, attack_name)
    probe_stderr = "/tmp/og_testbed/7b2_probe_%s_%s.err" % (mode_name, attack_name)
    _unlink_quiet(probe_out)
    probe_argv = [PY, str(BENIGN), "--probe-only", "--target", VIC_IP,
                  "--source-ip", ATT_IP, "--duration", "21",
                  "--probe-interval", "1.0", "--output", probe_out]
    probe_h = start_bg(probe_argv, ns=ATT, stdout_path=probe_stdout,
                       stderr_path=probe_stderr,
                       tag="7b2-probe-%s-%s" % (mode_name, attack_name))
    out["probe_argv"] = probe_h["cmd"]
    tcpdump_h = None
    pcap_path = "/tmp/og_testbed/7b2_rst.pcap"
    if capture_rst:
        _unlink_quiet(pcap_path)
        tcpdump_h = start_bg(["tcpdump", "-i", VIC_IF, "-w", pcap_path, "-U",
                              "tcp[tcpflags] & tcp-rst != 0"],
                             ns=VIC, stdout_path=pcap_path + ".out",
                             stderr_path=pcap_path + ".err",
                             tag="7b2-tcpdump")
        out["tcpdump_argv"] = tcpdump_h["cmd"]
        time.sleep(0.5)
    attack_h = start_bg(attack_argv, ns=ATT,
                        stdout_path="/tmp/og_testbed/7b2_atk_%s_%s.out"
                        % (mode_name, attack_name),
                        stderr_path="/tmp/og_testbed/7b2_atk_%s_%s.err"
                        % (mode_name, attack_name),
                        tag="7b2-%s-%s" % (mode_name, attack_name))
    attack_wait = wait_bg(attack_h, timeout=40)
    out["attack_wait"] = attack_wait
    if tcpdump_h is not None:
        out["tcpdump_stop_rc"] = stop_bg(tcpdump_h, timeout=10)
        try:
            out["rst_capture"] = parse_pcap_rst(pcap_path)
            out["rst_capture"]["pcap_path"] = pcap_path
        except Exception as exc:
            out["rst_capture"] = {"pcap_path": pcap_path,
                                  "parse_error": "%s: %s" % (type(exc).__name__, exc),
                                  "rst_frames": 0, "rst_checksum_valid": 0,
                                  "all_rst_valid": False}
    probe_wait = wait_bg(probe_h, timeout=35)
    out["probe_wait"] = probe_wait
    ss_stop.set()
    ss_thread.join(timeout=5)
    stats_after, _sa = get_stats()
    out["stats_delta"] = {
        "active_teardown_rst_injected": _delta(
            stats_before, stats_after, "active_teardown_rst_injected"),
        "soft_rl_throttled": _delta(stats_before, stats_after,
                                    "soft_rl_throttled"),
        "tier2_drop": _delta(stats_before, stats_after, "tier2_drop"),
        "tier2_pass": _delta(stats_before, stats_after, "tier2_pass"),
    }
    clean_ss = [c for c in ss_samples if c >= 0]
    out["ss"] = {"method": "ss -tn state established sport = :8080 in og_vic, 1/s",
                 "samples": ss_samples[:60],
                 "active_max": max(clean_ss) if clean_ss else None}
    parsed = None
    if Path(probe_out).exists():
        try:
            parsed = json.loads(Path(probe_out).read_text(encoding="utf-8"))
        except Exception:
            parsed = None
    if parsed is None:
        parsed = _parse_json_maybe(_read_text_file(probe_stdout))
    attempted = _as_int(parsed.get("flows_attempted"), 0)
    completed = _as_int(parsed.get("flows_completed"), 0)
    http200 = _as_int(parsed.get("http_200"), 0)
    out["probe"] = {
        "flows_attempted": attempted, "flows_completed": completed,
        "http_200": http200, "errors": _as_int(parsed.get("errors"), 0),
        "probe_success_http200": (float(http200) / float(attempted)
                                  if attempted > 0 else 0.0),
        "probe_success_completed": (float(completed) / float(attempted)
                                    if attempted > 0 else 0.0),
        "nginx_active_max_from_probe": parsed.get("nginx_active_max"),
        "median_latency_ms": parsed.get("median_latency_ms"),
        "parsed_trimmed": _trim_obj(parsed),
        "stderr_tail": _tail(_read_text_file(probe_stderr), 600),
    }
    return out


def test_7b2():
    rec = {"mode_config": {}, "runs": {}, "tool": {}}
    if not _attach_required(rec):
        rec["pass"] = False
        return rec
    shelp = run_capture(["slowhttptest", "-h"], timeout=10)
    rec["tool"]["slowhttptest"] = {
        "path": shutil.which("slowhttptest"), "rc": shelp["rc"],
        "timeout": shelp["timeout"],
        "stdout_head": "\n".join((shelp["stdout"] or "").splitlines()[:12]),
        "stderr_head": "\n".join((shelp["stderr"] or "").splitlines()[:4])}
    attacks = [
        ("slowloris", ["slowhttptest", "-H", "-c", "150", "-i", "1",
                       "-r", "50", "-t", "GET", "-u",
                       "http://10.10.2.2:8080/", "-l", "20"]),
        ("rudy", ["slowhttptest", "-B", "-c", "100", "-g", "-i", "2",
                  "-r", "50", "-t", "POST", "-u",
                  "http://10.10.2.2:8080/upload", "-l", "20"]),
        ("slow_read", ["slowhttptest", "-X", "-c", "150", "-x", "50",
                       "-t", "GET", "-u",
                       "http://10.10.2.2:8080/assets/large.bin", "-l", "20"]),
    ]
    modes = [("hard_drop", 1), ("active_teardown", 2)]
    results = {}
    for mode_name, mode_action in modes:
        results[mode_name] = {}
        cfg = loader_set_config(["--tcp-action", str(mode_action),
                                 "--tls-action", "3", "--tls-port", "8443"])
        rec["mode_config"][mode_name] = cfg
        time.sleep(1.0)
        for attack_name, attack_argv in attacks:
            _dr_deadline = time.monotonic() + 30.0
            while time.monotonic() < _dr_deadline:
                _nd, _ssd = _ss_established_8080()
                if _nd < 5:
                    break
                time.sleep(1.0)
            capture_rst = bool(mode_name == "active_teardown"
                               and attack_name == "slowloris")
            run_rec = _run_probe_and_attack(mode_name, mode_action,
                                            attack_name, attack_argv,
                                            capture_rst)
            results[mode_name][attack_name] = run_rec
            rec["runs"]["%s/%s" % (mode_name, attack_name)] = run_rec
            time.sleep(1.0)
    rec["criteria"] = {}
    teardown_ok = True
    contrast = {}
    for attack_name, _argv in attacks:
        td = results["active_teardown"][attack_name]["probe"][
            "probe_success_http200"]
        hd = results["hard_drop"][attack_name]["probe"][
            "probe_success_http200"]
        rec["criteria"]["teardown_%s_ge_0.80" % attack_name] = bool(td >= 0.80)
        teardown_ok = bool(teardown_ok and td >= 0.80)
        contrast[attack_name] = {"hard_drop": hd, "active_teardown": td,
                                 "hard_lt_teardown": bool(hd < td)}
    rec["contrast_hard_vs_teardown"] = contrast
    rst_cap = (results["active_teardown"]["slowloris"].get("rst_capture")
               or {})
    rec["criteria"]["rst_all_checksums_valid"] = bool(
        rst_cap.get("all_rst_valid") is True)
    rec["pass"] = bool(teardown_ok
                       and rec["criteria"]["rst_all_checksums_valid"])
    return rec


def test_7b3():
    rec = {}
    if not _attach_required(rec):
        rec["pass"] = False
        return rec
    rec["set_config"] = loader_set_config(
        ["--tcp-action", "4", "--tls-action", "3", "--tls-port", "8443",
         "--soft-rl-pps", "10", "--soft-rl-burst", "2"])
    stats_before, _sb = get_stats()
    benign_argv = ["curl", "-sk", "--max-time", "10",
                   "--resolve", "www.victim.local:8443:10.10.2.2",
                   "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                   "https://www.victim.local:8443/api/small"]

    def benign_curl(tag):
        cap = run_capture(benign_argv, ns=ATT, timeout=20)
        parts = (cap["stdout"] or "").strip().split()
        return {"stage": tag, "argv": cap["argv"], "rc": cap["rc"],
                "timeout": cap["timeout"],
                "http_code": parts[0] if parts else None,
                "size_download": _as_int(parts[1], None)
                if len(parts) > 1 else None,
                "stderr_tail": _tail(cap["stderr"], 400)}

    rec["benign_before"] = benign_curl("before_https_c2")
    sse_cap = run_capture(["curl", "-sS", "--max-time", "3",
                           "http://10.10.2.2:8080/sse"], ns=ATT, timeout=10)
    rec["sse_short"] = {"argv": sse_cap["argv"], "rc": sse_cap["rc"],
                        "timeout": sse_cap["timeout"],
                        "stdout_len": len(sse_cap["stdout"] or ""),
                        "stdout_head": (sse_cap["stdout"] or "")[:300],
                        "stderr_tail": _tail(sse_cap["stderr"], 400)}
    stats_before_c2, _sbc = get_stats()
    rec["stats_before_c2"] = stats_before_c2
    c2_out = "/tmp/og_testbed/7b3_https_c2.json"
    _unlink_quiet(c2_out)
    c2_argv = [PY, str(TLS_C2), "--transport", "https-c2",
               "--target", VIC_IP, "--port", "8443", "--sni",
               "c2.victim.local", "--clients", "4", "--duration", "12",
               "--beacons-per-conn", "40",               "--source-ip", ATT_IP, "-k", "--padding-bytes", "0",
               "--output", c2_out]
    tls_slow_out = "/tmp/og_testbed/7b3_tls_slow.json"
    _unlink_quiet(tls_slow_out)
    tls_slow_argv = [PY, str(SCRIPT_PATH), "--tls-slow-worker",
                     "--host", VIC_IP, "--port", "8443", "--sni",
                     "www.victim.local", "--conns", "8", "--duration", "12",
                     "--output", tls_slow_out]
    tls_slow_h = start_bg(tls_slow_argv, ns=ATT,
                          stdout_path="/tmp/og_testbed/7b3_tls_slow.out",
                          stderr_path="/tmp/og_testbed/7b3_tls_slow.err",
                          tag="7b3-tls-slow")
    rec["tls_slow_argv"] = tls_slow_h["cmd"]
    rec["tls_slow_wait"] = wait_bg(tls_slow_h, timeout=30)
    try:
        rec["tls_slow_result"] = _trim_obj(json.loads(Path(tls_slow_out).read_text(encoding="utf-8")))
    except Exception:
        rec["tls_slow_result"] = None
    c2_h = start_bg(c2_argv, ns=ATT,
                    stdout_path="/tmp/og_testbed/7b3_https_c2.out",
                    stderr_path="/tmp/og_testbed/7b3_https_c2.err",
                    tag="7b3-https-c2")
    rec["https_c2_argv"] = c2_h["cmd"]
    rec["https_c2_argv_note"] = ("c2.victim.local reached as "
                                 "--target 10.10.2.2 --sni c2.victim.local")
    rec["https_c2_wait"] = wait_bg(c2_h, timeout=40)
    c2_parsed = None
    if Path(c2_out).exists():
        try:
            c2_parsed = json.loads(Path(c2_out).read_text(encoding="utf-8"))
        except Exception:
            c2_parsed = None
    if c2_parsed is None:
        c2_parsed = _parse_json_maybe(
            _read_text_file("/tmp/og_testbed/7b3_https_c2.out"))
    rec["https_c2_result"] = _trim_obj(c2_parsed)
    rec["benign_after"] = benign_curl("after_https_c2")
    stats_after, _sa = get_stats()
    rec["stats_delta"] = {
        "soft_rl_throttled": _delta(stats_before_c2, stats_after,
                                    "soft_rl_throttled"),
        "active_teardown_rst_injected": _delta(
            stats_before_c2, stats_after, "active_teardown_rst_injected"),
        "tier2_drop": _delta(stats_before_c2, stats_after, "tier2_drop"),
        "stats_keys_present": sorted(stats_after.keys()),
        "note": ("deltas measured from just before the :8443 load "
                 "starts (after benign/SSE phase); tcp-action is "
                 "SHADOW(4) in this test so only the tls-port "
                 "action can throttle/reset :8443 flows"),
    }
    rec["criteria"] = {
        "soft_rl_throttled_gt0": bool(
            rec["stats_delta"]["soft_rl_throttled"] > 0),
        "rst_injected_delta_eq0": bool(
            rec["stats_delta"]["active_teardown_rst_injected"] == 0),
        "benign_after_200_rc0": bool(
            rec["benign_after"]["rc"] == 0
            and rec["benign_after"]["http_code"] == "200"),
    }
    rec["pass"] = bool(all(rec["criteria"].values()))
    return rec


def test_7b4():
    rec = {"tool": {}, "tracked": {}}
    if not _attach_required(rec):
        rec["pass"] = False
        return rec
    rec["tool"]["hping3_path"] = shutil.which("hping3")
    ready = "/tmp/og_testbed/7b4_ready.json"
    go = "/tmp/og_testbed/7b4_go"
    result_path = "/tmp/og_testbed/7b4_result.json"
    for f in (ready, go, result_path):
        _unlink_quiet(f)
    worker_argv = [PY, str(SCRIPT_PATH), "--tracked-worker",
                   "--ready", ready, "--go", go, "--result", result_path,
                   "--count", "20", "--host", VIC_IP, "--port", "8080",
                   "--source-ip", ATT_IP, "--refresh-s", "4",
                   "--wait-timeout", "150"]
    _drain_deadline = time.monotonic() + 40.0
    while time.monotonic() < _drain_deadline:
        _n0, _ss0 = _ss_established_8080()
        if _n0 < 5:
            break
        time.sleep(1.0)
    rec["tracked"]["pre_worker_established_8080"] = _ss0
    worker_h = start_bg(worker_argv, ns=ATT,
                        stdout_path="/tmp/og_testbed/7b4_worker.out",
                        stderr_path="/tmp/og_testbed/7b4_worker.err",
                        tag="7b4-tracked")
    rec["tracked"]["worker_argv"] = worker_h["cmd"]
    ready_info = None
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if Path(ready).exists():
            try:
                ready_info = json.loads(Path(ready).read_text(encoding="utf-8"))
            except Exception:
                ready_info = None
            if ready_info is not None:
                break
        if worker_h["proc"].poll() is not None:
            break
        time.sleep(0.25)
    rec["tracked"]["ready"] = ready_info
    rec["tracked"]["ready_seen"] = bool(ready_info is not None
                                        and len(ready_info.get("ports") or []) == 20)
    stats_before, _sb = get_stats()
    dump_before_rec, dump_before_rows = dump_flows("7b4_before")
    rec["flow_count_before"] = dump_before_rec["row_count"]
    floods = [
        ("syn", ["hping3", "-S", "--rand-source", "-i", "u200", "-p", "8080",
                 VIC_IP]),
        ("ack", ["hping3", "-A", "--rand-source", "-i", "u200", "-p", "8080",
                 VIC_IP]),
        ("udp", ["hping3", "--udp", "--rand-source", "-i", "u200", "-p",
                 "8080", VIC_IP]),
    ]
    rec["floods"] = {}
    for fname, fargv in floods:
        if not rec["tool"]["hping3_path"]:
            rec["floods"][fname] = {"argv": fargv, "skipped": True,
                                    "error": "hping3 not found on PATH"}
            continue
        fh = start_bg(fargv, ns=ATT,
                      stdout_path="/tmp/og_testbed/7b4_hping_%s.out" % fname,
                      stderr_path="/tmp/og_testbed/7b4_hping_%s.err" % fname,
                      tag="7b4-hping-%s" % fname)
        time.sleep(6.0)
        rc = stop_bg(fh, timeout=10)
        rec["floods"][fname] = {
            "argv": fh["cmd"], "stop_rc": rc,
            "method": "start_bg in og_att, SIGTERM after 6.0s",
            "stdout_tail": _tail(_read_text_file(
                "/tmp/og_testbed/7b4_hping_%s.out" % fname), 800),
            "stderr_tail": _tail(_read_text_file(
                "/tmp/og_testbed/7b4_hping_%s.err" % fname), 400)}
    dump_after_rec, dump_after_rows = dump_flows("7b4_after")
    rec["flow_count_after"] = dump_after_rec["row_count"]
    rec["flow_count_delta"] = int(rec["flow_count_after"]
                                  - rec["flow_count_before"])
    stats_after, _sa = get_stats()
    rec["stats_delta"] = {
        "syn_stateless_passed": _delta(stats_before, stats_after,
                                       "syn_stateless_passed"),
        "unsolicited_ack_filtered": _delta(stats_before, stats_after,
                                           "unsolicited_ack_filtered"),
        "subnet_rl_dropped": _delta(stats_before, stats_after,
                                    "subnet_rl_dropped"),
        "flow_creates": _delta(stats_before, stats_after, "flow_creates"),
    }
    # Release the tracked worker; it sends the second request on each conn.
    try:
        Path(go).touch()
    except OSError as exc:
        rec["tracked"]["go_touch_error"] = "%s: %s" % (type(exc).__name__, exc)
    rec["tracked"]["worker_wait"] = wait_bg(worker_h, timeout=90)
    worker_result = None
    if Path(result_path).exists():
        try:
            worker_result = json.loads(Path(result_path).read_text(
                encoding="utf-8"))
        except Exception:
            worker_result = None
    if worker_result is None:
        worker_result = _parse_json_maybe(
            _read_text_file("/tmp/og_testbed/7b4_worker.out"))
    rec["tracked"]["result"] = _trim_obj(worker_result)
    alive = _as_int(worker_result.get("alive"), -1)
    rec["criteria"] = {
        "hping3_present": bool(rec["tool"]["hping3_path"]),
        "tracked_ready_20": bool(rec["tracked"]["ready_seen"]),
        "alive_20_of_20": bool(alive == 20),
        "flow_count_delta_lt_500": bool(rec["flow_count_delta"] < 500),
        "syn_stateless_passed_gt0": bool(
            rec["stats_delta"]["syn_stateless_passed"] > 0),
        "unsolicited_ack_filtered_gt0": bool(
            rec["stats_delta"]["unsolicited_ack_filtered"] > 0),
    }
    rec["criteria_note"] = ("subnet_rl_dropped recorded but not gating: "
                            "per-/24 rand-source spread may stay under the "
                            "subnet bucket (brief fallback criterion)")
    rec["pass"] = bool(all(rec["criteria"].values()))
    return rec


def test_7b5():
    rec = {"a_mimicry": {}, "b_token_bucket": {}, "c_epoch_cache": {},
           "d_verifier_snapshot": {}}
    attached = bool(_STATE.get("attach_ok"))
    # ---- (a) delayed mimicry
    if attached:
        rec["a_mimicry"]["set_config"] = loader_set_config(
            ["--tcp-action", "2", "--tls-action", "3", "--tls-port", "8443"])
    stats_before_a, _sb = get_stats() if attached else ({}, {})
    if attached:
        cap = run_capture([PY, str(SCRIPT_PATH), "--mimicry-worker",
                           "--host", VIC_IP, "--port", "8080",
                           "--source-ip", ATT_IP, "--gets", "35",
                           "--drip-bytes", "80", "--drip-delay", "0.25"],
                          ns=ATT, timeout=90)
        worker = _parse_json_maybe(cap["stdout"])
        rec["a_mimicry"]["worker"] = {
            "argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
            "result": worker,
            "stderr_tail": _tail(cap["stderr"], 600)}
        dump_rec, rows = dump_flows("7b5a")
        rec["a_mimicry"]["dump"] = {k: dump_rec[k] for k in
                                    ("path", "rc", "row_count")}
        sport = _as_int(worker.get("src_port"), None)
        row = find_flow(rows, ATT_IP, VIC_IP, 8080, src_port=sport,
                        prefer="pkt_count") if sport else None
        rec["a_mimicry"]["flow"] = {
            "found": bool(row is not None),
            "epoch_id": _row_int(row, "epoch_id") if row else None,
            "action_taken": _row_int(row, "action_taken") if row else None,
            "teardown_rst_sent": (_row_int(row, "teardown_rst_sent")
                                  if row else None),
            "ever_flagged": _row_int(row, "ever_flagged") if row else None,
            "row": row}
        time.sleep(0.5)
        stats_after_a, _sa = get_stats()
        rec["a_mimicry"]["stats_delta"] = {
            "active_teardown_rst_injected": _delta(
                stats_before_a, stats_after_a, "active_teardown_rst_injected"),
            "tier2_drop": _delta(stats_before_a, stats_after_a, "tier2_drop")}
        rec["a_mimicry"]["pass_a"] = bool(
            row is not None
            and _row_int(row, "epoch_id") >= 1
            and (rec["a_mimicry"]["stats_delta"][
                "active_teardown_rst_injected"] > 0
                 or rec["a_mimicry"]["stats_delta"]["tier2_drop"] > 0))
    else:
        rec["a_mimicry"]["error"] = "attach failed; sub-test not evaluable"
        rec["a_mimicry"]["pass_a"] = False
    # ---- (b) token bucket / ringbuf in SHADOW
    if attached:
        rec["b_token_bucket"]["set_config"] = loader_set_config(
            ["--tcp-action", "4", "--ringbuf", "1", "--rate", "100",
             "--burst", "16", "--cooldown-ms", "0"])
        slow_out = "/tmp/og_testbed/7b5b_slowloris.json"
        _unlink_quiet(slow_out)
        atk_argv = [PY, str(SLOWLORIS), "--conns", "160", "--duration", "14",
                    "--target", VIC_IP, "--port", "8080",
                    "--source-ip", ATT_IP, "--output", slow_out]
        stats_b0, _s0 = get_stats()
        base_emitted = _as_int(stats_b0.get("ringbuf_emitted"), 0)
        base_reserve = _as_int(stats_b0.get("ringbuf_reserve_failed"), 0)
        atk_h = start_bg(atk_argv, ns=ATT,
                         stdout_path="/tmp/og_testbed/7b5b_atk.out",
                         stderr_path="/tmp/og_testbed/7b5b_atk.err",
                         tag="7b5b-atk")
        t0 = time.monotonic()
        # Sample t=5..9s: flows age past the model 3s duration gate during
        # the 0..4s pre-roll, so flagged evals flow through the whole window.
        series = [{"t_rel": 4.0, "ringbuf_emitted": base_emitted}]
        for k in range(5, 13):
            target_t = t0 + float(k)
            delay = target_t - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            st, _sr = get_stats()
            series.append({"t_rel": round(time.monotonic() - t0, 3),
                           "ringbuf_emitted": _as_int(
                               st.get("ringbuf_emitted"), base_emitted)})
        atk_wait = wait_bg(atk_h, timeout=40)
        stats_b1, _s1 = get_stats()
        total_emitted = _delta(stats_b0, stats_b1, "ringbuf_emitted")
        reserve_delta = _delta(stats_b0, stats_b1, "ringbuf_reserve_failed")
        buckets = []
        for i in range(1, len(series)):
            buckets.append(int(series[i]["ringbuf_emitted"]
                               - series[i - 1]["ringbuf_emitted"]))
        rec["b_token_bucket"].update({
            "attack_argv": atk_h["cmd"], "attack_wait": atk_wait,
            "series_1s": series, "buckets_per_sec": buckets,
            "total_emitted_delta": int(total_emitted),
            "reserve_failed_delta": int(reserve_delta),
            "rate_limited_delta": _delta(stats_b0, stats_b1,
                                         "ringbuf_rate_limited"),
            "cooldown_suppressed_delta": _delta(
                stats_b0, stats_b1, "ringbuf_cooldown_suppressed"),
            "stats_keys_present": sorted(stats_b1.keys()),
        })
        if Path(slow_out).exists():
            try:
                rec["b_token_bucket"]["attack_result"] = _trim_obj(json.loads(
                    Path(slow_out).read_text(encoding="utf-8")))
            except Exception:
                rec["b_token_bucket"]["attack_result"] = None
        rec["b_token_bucket"]["pass_b"] = bool(
            total_emitted >= 250
            and len(buckets) >= 5 and all(b > 0 for b in buckets)
            and reserve_delta == 0)
        rec["b_token_bucket"]["criterion_note"] = (
            "pass_b requires total emitted delta >=250, every 1s bucket "
            ">0 and reserve_failed delta ==0 (brief criterion, recorded "
            "as measured)")
    else:
        rec["b_token_bucket"]["error"] = "attach failed; sub-test not evaluable"
        rec["b_token_bucket"]["pass_b"] = False
    # ---- (c) epoch fast-path cache + probabilistic audits
    if attached:
        rec["c_epoch_cache"]["set_config"] = loader_set_config(
            ["--tcp-action", "2", "--tls-action", "3", "--tls-port", "8443",
             "--audit-mask", "31", "--rate", "300", "--burst", "32",
             "--cooldown-ms", "5000"])
        stats_before_c, _sb = get_stats()
        downloads = []
        cap = {"stdout": "", "rc": None, "timeout": False, "argv": []}
        for _dl in range(6):
            cap = run_capture(["curl", "-sS", "--max-time", "20", "-o", "/dev/null",
                               "-w", "%{http_code} %{size_download}",
                               "http://%s:8080/assets/large.bin" % VIC_IP],
                              ns=ATT, timeout=40)
            _parts = (cap["stdout"] or "").strip().split()
            downloads.append({"rc": cap["rc"],
                              "http_code": _parts[0] if _parts else None,
                              "size_download": _as_int(_parts[1], None) if len(_parts) > 1 else None})
        parts = (cap["stdout"] or "").strip().split()
        stats_after_c, _sa = get_stats()
        rec["c_epoch_cache"]["downloads"] = downloads
        hits_delta = _delta(stats_before_c, stats_after_c,
                            "fast_path_cache_hits")
        audits_delta = _delta(stats_before_c, stats_after_c,
                              "probabilistic_audits")
        rec["c_epoch_cache"].update({
            "curl": {"argv": cap["argv"], "rc": cap["rc"],
                     "timeout": cap["timeout"],
                     "http_code": parts[0] if parts else None,
                     "size_download": _as_int(parts[1], None)
                     if len(parts) > 1 else None,
                     "stderr_tail": _tail(cap["stderr"], 400)},
            "fast_path_cache_hits_delta": int(hits_delta),
            "probabilistic_audits_delta": int(audits_delta),
        })
        rec["c_epoch_cache"]["pass_c"] = bool(hits_delta > 0
                                              and audits_delta > 0)
    else:
        rec["c_epoch_cache"]["error"] = "attach failed; sub-test not evaluable"
        rec["c_epoch_cache"]["pass_c"] = False
    # ---- (d) verifier snapshot (bench runs even without attach)
    att = _STATE.get("attach") or {}
    att_json = att.get("json") or {}
    snap = rec["d_verifier_snapshot"]
    snap["attach_json_counts"] = {}
    for key in ("tier1", "tier2", "egress_tc"):
        prog = att_json.get(key) or {}
        snap["attach_json_counts"][key] = {
            "verifier_processed_insns": prog.get("verifier_processed_insns"),
            "jited_prog_len": prog.get("jited_prog_len"),
            "xlated_prog_len": prog.get("xlated_prog_len"),
            "nr_prog_insns": prog.get("nr_prog_insns")}
    snap["attach_stderr_tail"] = _tail(att.get("stderr", ""), 1500)
    bench_argv = [str(LOADER), "og-bench", str(T1_OBJ), str(T2_OBJ),
                  "--tier1-model", str(T1_CSV), "--tier2-model", str(T2_CSV),
                  "--repeats", "200"]
    bcap = run_capture(bench_argv, timeout=90)
    bjson = _parse_json_maybe(bcap["stdout"])
    snap["og_bench"] = {"argv": bench_argv, "rc": bcap["rc"],
                        "timeout": bcap["timeout"],
                        "json": _trim_obj(bjson),
                        "stderr_tail": _tail(bcap["stderr"], 800)}
    for label, obj in (("vanilla", VANILLA_OBJ), ("noop", NOOP_OBJ)):
        argv = [str(LOADER), "bench", str(obj), "--repeats", "200"]
        c = run_capture(argv, timeout=90)
        pj = _parse_json_maybe(c["stdout"])
        snap[label] = {"argv": argv, "rc": c["rc"], "timeout": c["timeout"],
                       "verifier_processed_insns": pj.get(
                           "verifier_processed_insns"),
                       "nr_prog_insns": pj.get("nr_prog_insns"),
                       "duration_ns_per_pkt": pj.get("duration_ns_per_pkt"),
                       "stderr_tail": _tail(c["stderr"], 600)}
    counts = [snap["attach_json_counts"][k]["verifier_processed_insns"]
              for k in ("tier1", "tier2", "egress_tc")]
    counts += [snap["vanilla"]["verifier_processed_insns"],
               snap["noop"]["verifier_processed_insns"]]
    snap["all_counts_present"] = bool(
        all(isinstance(c, int) for c in counts))
    snap["pass_d"] = bool(snap["all_counts_present"] and attached)
    rec["criteria"] = {
        "a_mimicry": bool(rec["a_mimicry"].get("pass_a")),
        "b_token_bucket": bool(rec["b_token_bucket"].get("pass_b")),
        "c_epoch_cache": bool(rec["c_epoch_cache"].get("pass_c")),
        "d_verifier_snapshot": bool(snap["pass_d"]),
    }
    rec["pass"] = bool(all(rec["criteria"].values()))
    return rec


# ---------------------------------------------------------------- summary

def _dump(lines, prefix, obj, depth=0):
    if isinstance(obj, dict):
        for k, v in obj.items():
            _dump(lines, "%s.%s" % (prefix, k) if prefix else str(k), v,
                  depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 8:
            lines.append("  %s = [list len=%d first=%s]"
                         % (prefix, len(obj), _fmt(obj[0])[:200]))
        else:
            for i, v in enumerate(obj):
                _dump(lines, "%s[%d]" % (prefix, i), v, depth + 1)
    else:
        lines.append("  %s = %s" % (prefix, _fmt(obj)))


def render_summary(receipt):
    lines = []
    lines.append("OrthoGuard-XDP Phase 7B dataplane verification summary")
    lines.append("phase = phase7b-dataplane")
    summ = receipt.get("summary") or {}
    lines.append("all_pass = %s" % _fmt(summ.get("all_pass")))
    lines.append("failed_tests = %s" % _fmt(summ.get("failed")))
    lines.append("runtime_s = %s" % _fmt(summ.get("runtime_s")))
    lines.append("  python = %s" % ((receipt.get("phase") or {}).get("python")))
    lines.append("  %s" % RULE9_DISCLAIMER)
    lines.append("")
    lines.append("== Models ==")
    _dump(lines, "models", receipt.get("models") or {})
    lines.append("")
    lines.append("== Attach ==")
    _dump(lines, "attach", receipt.get("attach") or {})
    tests = receipt.get("tests") or {}
    for key in ("7B-1", "7B-2", "7B-3", "7B-4", "7B-5"):
        blk = tests.get(key)
        if not isinstance(blk, dict):
            continue
        lines.append("")
        lines.append("== %s status=%s pass=%s =="
                     % (key, blk.get("status"), _fmt(blk.get("pass"))))
        _dump(lines, key, blk)
    lines.append("")
    lines.append("== Cleanup ==")
    _dump(lines, "cleanup", receipt.get("cleanup") or {})
    lines.append("")
    lines.append("== Environment ==")
    _dump(lines, "environment", receipt.get("environment") or {})
    lines.append("")
    lines.append("== Tools ==")
    _dump(lines, "tools", receipt.get("tools") or {})
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- main

def _binary_record(path):
    p = Path(path)
    try:
        return {"path": str(p), "exists": bool(p.exists()),
                "size": int(p.stat().st_size) if p.exists() else None}
    except OSError:
        return {"path": str(p), "exists": False, "size": None}


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "--tls-slow-worker":
        return _tls_slow_worker(argv[1:])
    if argv and argv[0] == "--tracked-worker":
        return _tracked_worker(argv[1:])
    if argv and argv[0] == "--mimicry-worker":
        return _mimicry_worker(argv[1:])
    t_start = time.monotonic()
    receipt = {
        "phase": {"name": "phase7b-dataplane",
                  "generated_unix": int(time.time()),
                  "repo": str(REPO),
                  "python": PY,
                  "sys_executable": sys.executable,
                  "contract": ("runs after testbed/setup_testbed.sh with "
                               "binaries built; testbed UP; this script "
                               "attaches og_vic only and always detaches")},
        "environment": {},
        "tools": {},
        "models": {},
        "attach": {},
        "tests": {},
        "cleanup": {},
        "summary": {"all_pass": False, "failed": [], "runtime_s": None},
        "errors": {"top_error": None},
    }
    test_funcs = [("7B-1", test_7b1), ("7B-2", test_7b2),
                  ("7B-3", test_7b3), ("7B-4", test_7b4),
                  ("7B-5", test_7b5)]
    attach_argv = []
    try:
        try:
            Path("/tmp/og_testbed").mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        uname = run_capture(["uname", "-a"], timeout=15)
        receipt["environment"]["uname"] = (uname["stdout"] or "").strip()
        nproc = run_capture(["nproc"], timeout=15)
        receipt["environment"]["nproc"] = _as_int(
            (nproc["stdout"] or "").strip(), None)
        nslist = run_capture(["ip", "netns", "list"], timeout=15)
        receipt["environment"]["netns_list"] = [
            ln.split()[0] for ln in (nslist["stdout"] or "").splitlines()
            if ln.strip()]
        receipt["environment"]["netns_list_rc"] = nslist["rc"]
        receipt["environment"]["binaries"] = {
            "og_loader": _binary_record(LOADER),
            "tier1_obj": _binary_record(T1_OBJ),
            "tier2_obj": _binary_record(T2_OBJ),
            "egress_obj": _binary_record(EG_OBJ),
            "vanilla_obj": _binary_record(VANILLA_OBJ),
            "noop_obj": _binary_record(NOOP_OBJ),
        }
        receipt["tools"] = {
            "curl": _tool_first_line("curl", ["--version"]),
            "ss": _tool_first_line("ss", ["-h"]),
            "tcpdump": _tool_first_line("tcpdump", ["--version"]),
            "slowhttptest": _tool_first_line("slowhttptest", ["-h"]),
            "hping3_path": shutil.which("hping3"),
            "tc_path": shutil.which("tc"),
        }
        # Deterministic models first (script-generated at runtime).
        try:
            receipt["models"] = generate_models()
        except Exception as exc:
            receipt["models"] = {
                "route": "primary", "fallback_used": False,
                "generate_error": "%s: %s" % (type(exc).__name__, exc)}
        # Best-effort clear of any stale host attach, then attach og_vic only.
        try:
            os.makedirs(PIN_DIR, exist_ok=True)
        except OSError:
            pass
        pre = loader_cap(["og-detach-host", VIC_IF, PIN_DIR,
                          "--netns", VIC], timeout=30)
        receipt["cleanup"]["pre_detach"] = {
            "argv": pre["argv"], "rc": pre["rc"], "timeout": pre["timeout"],
            "json": _parse_json_maybe(pre["stdout"]),
            "stderr_tail": _tail(pre["stderr"], 800)}
        attach_argv = [str(LOADER), "og-attach-host", VIC_IF,
                       str(T1_OBJ), str(T2_OBJ), str(EG_OBJ), PIN_DIR,
                       "--netns", VIC, "--enforce", "1", "--bidir", "1",
                       "--min-pkts", "3",
                       "--tier1-model", str(T1_CSV),
                       "--tier2-model", str(T2_CSV),
                       "--victim-ip", VIC_IP,
                       "--ringbuf", "1", "--rate", "300", "--burst", "32",
                       "--cooldown-ms", "5000",
                       "--tier2-threshold", "0",
                       "--sticky-weight", "30", "--other-weight", "10",
                       "--tcp-action", "2", "--tls-action", "3",
                       "--tls-port", "8443",
                       "--soft-rl-pps", "20", "--soft-rl-burst", "2",
                       "--audit-mask", "31",
                       "--quarantine-s", "30",
                       "--subnet-rate", "200", "--subnet-burst", "100",
                       "--syn-gate", "1", "--unsol-ack", "1"]
        acap = run_capture(attach_argv, timeout=90)
        aj = _parse_json_maybe(acap["stdout"])
        _vc = {}
        for key in ("tier1", "tier2", "egress_tc"):
            prog = aj.get(key) if isinstance(aj, dict) else None
            _vc[key] = prog.get("verifier_processed_insns") \
                if isinstance(prog, dict) else None
        receipt["attach"] = {
            "argv": attach_argv, "rc": acap["rc"], "timeout": acap["timeout"],
            "tc_attached": aj.get("tc_attached") if isinstance(aj, dict) else None,
            "json": _trim_obj(aj) if isinstance(aj, dict) else {"raw": str(aj)},
            "verifier_counts": _vc,
            "stdout_tail": _tail(acap["stdout"], 1000),
            "stderr_tail": _tail(acap["stderr"], 2000),
        }
        attach_ok = bool(acap["rc"] == 0 and isinstance(aj, dict)
                         and aj.get("tc_attached") is True)
        _STATE["attach"] = receipt["attach"]
        _STATE["attach_ok"] = attach_ok
        stats0, stats0_rec = get_stats() if attach_ok else ({}, {})
        _STATE["stats0"] = stats0
        receipt["attach"]["stats_baseline_rc"] = stats0_rec.get("rc")
        _STATE["stats0"] = stats0

        for key, func in test_funcs:
            try:
                rec = func()
            except Exception as exc:
                rec = {"pass": False, "status": "fail",
                       "error": "%s: %s" % (type(exc).__name__, exc)}
            if not isinstance(rec, dict):
                rec = {"pass": False, "status": "fail",
                       "error": "test returned non-dict"}
            rec.setdefault("pass", False)
            rec.setdefault("status", "pass" if rec["pass"] else "fail")
            receipt["tests"][key] = rec
            print("%s status=%s" % (key, rec.get("status")), flush=True)
    except Exception as exc:
        receipt["errors"]["top_error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        cleanup_all_bg()
        # Always detach + verify the TC filter is gone in og_vic.
        try:
            dcap = run_capture([str(LOADER), "og-detach-host", VIC_IF,
                                PIN_DIR, "--netns", VIC], timeout=40)
            receipt["cleanup"]["detach"] = {
                "argv": dcap["argv"], "rc": dcap["rc"],
                "timeout": dcap["timeout"],
                "json": _parse_json_maybe(dcap["stdout"]),
                "stdout_tail": _tail(dcap["stdout"], 600),
                "stderr_tail": _tail(dcap["stderr"], 1000)}
        except Exception as exc:
            receipt["cleanup"]["detach_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        try:
            tcap = run_capture(["tc", "filter", "show", "dev", VIC_IF,
                                "egress"], ns=VIC, timeout=15)
            receipt["cleanup"]["tc_filter_show_og_vic"] = {
                "argv": tcap["argv"], "rc": tcap["rc"],
                "timeout": tcap["timeout"],
                "stdout": (tcap["stdout"] or "")[:600],
                "stderr_tail": _tail(tcap["stderr"], 400),
                "stdout_empty": bool(not (tcap["stdout"] or "").strip())}
        except Exception as exc:
            receipt["cleanup"]["tc_filter_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        try:
            xcap = run_capture(["ip", "-details", "link", "show", "dev",
                                VIC_IF], ns=VIC, timeout=15)
            xout = (xcap["stdout"] or "")
            receipt["cleanup"]["xdp_after_detach_og_vic"] = {
                "argv": xcap["argv"], "rc": xcap["rc"],
                "has_xdp_prog": bool(re.search(r"\bxdp\b[^\n]*prog|prog[^\n]*\bxdp\b",
                                               xout, re.I)),
                "stdout_tail": _tail(xout, 800)}
        except Exception as exc:
            receipt["cleanup"]["xdp_after_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        try:
            receipt["environment"]["nsenter_methods"] = dict(_NS_METHOD)
        except Exception:
            pass
        failed = [k for k, _f in test_funcs
                  if not ((receipt["tests"].get(k) or {}).get("pass"))]
        receipt["summary"] = {
            "all_pass": bool(not failed
                             and len(receipt["tests"]) == len(test_funcs)),
            "failed": failed,
            "runtime_s": round(time.monotonic() - t_start, 3)}
        RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
        with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
            fh.write("\n")
        with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_summary(receipt))
        print("run_phase7b_verify: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT), flush=True)
    return 0 if receipt["summary"]["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())