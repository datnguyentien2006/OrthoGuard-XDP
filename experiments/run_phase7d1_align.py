#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7D-1 live alignment orchestrator (Track B, Brief T3b).

Run AFTER testbed setup (og_att/og_mid/og_vic up, nginx + upload_sink +
c2 backend up in og_vic) and after data-plane objects are built
(data_plane/og_loader, orthoguard_tier1.bpf.o, orthoguard_tier2.bpf.o,
orthoguard_egress_tc.bpf.o, vanilla_xdp.bpf.o, xdp_pass_noop.bpf.o,
c_og_eval, c_tree_eval). This script NEVER runs setup itself; the
testbed is assumed UP (primary owns setup/teardown/run). Primary run:
  python experiments/run_phase7d1_align.py        (timeout 2400s)

Receipt: docs/receipts/phase7d1-live-align.json (top-level values are
dicts only) + phase7d1-live-align-summary.txt; written on failure paths
too. Models: models/phase7d1_live/. Golden recaptured (self-contained,
seeds fixed) to datasets/phase7d1_golden_v2.csv -- the sealed
phase7c_golden_v2.csv is never overwritten.

REUSE (import, not copy): experiments/run_phase7c_live_rq2.py is loaded
as a module via importlib (main-guarded). Reused: capture_session,
windows_for_split, build_split_arrays, _find_capture_models,
attach_host_capture, attach_host_live, detach_host, verify_pins_gone,
get_stats, stats_deltas, dump_delta, loader_cap/loader_set_config,
start_bg/wait_bg/stop_bg/cleanup_all_bg, _live_benign_window,
_live_attack_window, _probe_argv, _curl8443, _tls_c2_argv, _eot_argv,
_ss_sampler/wait_ss_low, _agent_summary/_probe_summary/_parse_output_json,
offline_eval, parity_checks, cross_view, helpers (_as_int/_as_dict/_tail/
_trim_obj/_jsonable/_sha256_file/_cap_rec/_flow_tuple/_expert_from_key/
_parse_json_maybe/_read_text_file), SEEDS/OG_SPECS/SINGLE_SPECS/
BENIGN_SUBGROUPS_LIVE/STATS_DELTA_KEYS. experiments/run_phase7c_pcap_rq1.py
is also loaded as a module (main-guarded) for _calibrate_single_and_relabel
(tau sweep) and _og_calibration_record (keep-list incl. tier1_pareto,
eps_t1_frac/eps_t1_scale, tier1_pareto_feasible, leaf_escape_rates).
Deviation notes where rq2 wholesale functions could not be reused as-is:
the capture loop and training are re-implemented in this file around the
reused primitives (documented at each site) because (a) rq2.run_captures
would overwrite the sealed phase7c golden CSV and (b) rq2.train_models
trains AdvTrain on perturbed-augmented rows whereas the 7D-1 recipe
(rq1 script, current) is AdvTrain CLEAN-only robust with NO augmentation
(augmented perturbed copies poison benign leaves -> flat tau sweep).
Exceptions with small copied bodies: the timeout-safe mimicry worker
(section E, explicitly required to be a modified copy in THIS file, rq2
script untouched) and a dump_flows variant (table parameter + phase7d1
dump-CSV prefix; assigned over rq2.dump_flows so reused windows use it).

LOGS: rq2._log_path is patched here so every run_capture/start_bg
subprocess log lands at /tmp/og_testbed/phase7d1_*.log (concise prints
only). Known filename caveat from reused rq2 code (not subprocess logs):
capture_session writes cap CSVs named phase7c_live_cap_<wid>.csv and
vendor telemetry/agent JSONs under /tmp/og_testbed with phase7c_live_
prefixes; those paths are recorded verbatim in the receipt.

PIPELINE
A. CAPTURE+RETRAIN: rq2 capture machinery (capture_session /
   windows_for_split / build_split_arrays) for TRAIN/CAL/GOLDEN/EVAL with
   registry seeds (same menus as rq2). Recapture ALL splits incl. golden
   (deterministic generators). Disjointness on (window_id, 5-tuple)
   instance keys via seed_hygiene (rq2 logic); raw 5-tuple overlaps
   recorded. Expert ids: KERNEL expert_id column from ringbuf rows
   (row["expert_id"], og-read-ringbuf --out-csv) when present and valid,
   else sha256(family|tuple)[:8] % 3 fallback (_expert_from_key); the
   per-split counts of each source are recorded in the receipt.
   Train 6 models mirroring rq1 recipes: OG via OrthoGuardTrainer.fit +
   current calibrate() (all-rows + tier1 Pareto sweep + escape-rate
   demotion; bidir first for shared min_pkts, forced on the other OGs);
   Vanilla (12 feats, lam0, non-robust, clean), AdvTrain (12 feats,
   lam1.5, robust, CLEAN rows only, 0 copies), CostAware-Static (18 feats,
   lam1.5, robust, clean), singles tau-swept on CAL gated at shared
   min_pkts with leaf relabelling (rq1 helper). Saved to
   models/phase7d1_live/ + calibration.json (OG records keep tier1_pareto
   tables + eps_t1_frac/eps_t1_scale fields via rq1 record keep;
   bidir/unidir/nomtd eot subdicts + ortho_bidir_* aliases included).
   Parity on EVAL rows: c_og_eval x3 + c_tree_eval x3, first 1000
   evaluated vectors, mismatches recorded (rq2 parity_checks).
   Cross-view Spearman: rq2 in-script computation (tier2 expert
   leaf-score series over evaluated EVAL rows).

B. CHECK 7D1-1 offline+live benign:
   - Offline EVAL (full-denominator, shared min_pkts gated) per-model
     FPR/recall/F1 (rq2 offline_eval). Criterion recorded (not fabricated):
     og_bidir FPR <= 0.05 pass/fail field.
   - Live benign per subgroup (normal, http2, sse, chunked_upload,
     flash, chaos_noise) for OG-Bidir (og-attach-host, calibrated knobs
     incl. --audit-mask 31 via rq2 attach_host_live), kernel Vanilla
     (og-attach-vanilla-host --model vanilla.csv) and kernel AdvTrain
     (og-attach-vanilla-host --model advtrain.csv; singles get
     --enforce 1 --min-pkts <shared> --victim-ip 10.10.2.2 --bidir 1).
     Generator window via rq2 _live_benign_window (live_multi_benign CLI,
     concurrent probe): completion/p95 from generator JSON, live FPR
     proxy = og-dump-flows key-set delta flagged fraction among new
     flows (method recorded). Live offload: OG =
     d(tier1_fast_pass)/(d(tier1_fast_pass)+d(tier1_escalate_t2));
     Vanilla/AdvTrain = d(tier1_fast_pass)/(d(tier1_fast_pass)+
     d(tier1_fast_drop)) -- mapping per vanilla_xdp.bpf.c header: a
     vanilla walk resolving to leaf class 0 increments tier1_fast_pass,
     leaf class 1 increments tier1_fast_drop (enforce mode); there is no
     tier2 escalation counter for singles.
   - og-bench: og_loader og-bench with phase7d1_live OG-Bidir
     tier1/tier2 objects+models, seeded by in-script search of the
     recaptured golden pool (benign seed: label0, pkt_count>=shared,
     tier1==0 clear-benign -> tier2_execs 0 fast; attack seed: label1,
     pkt_count>=shared, tier1==2 uncertain -> escalates to tier2),
     written as single-row --input-flows CSVs with --seed-* flags
     (loader usage; phase6 seeded-bench pattern), 3 trials x 100000
     repeats, tier2_execs medians recorded. Legacy bench for
     vanilla_xdp.bpf.o (with vanilla.csv) and xdp_pass_noop.bpf.o,
     durations recorded. If a seed row is not found the og-bench run is
     unseeded and seed_row_found=false is recorded (never invented).

C. CHECK 7D1-2 :8443 zero-RST + rescue:
   - OG-Bidir attach (rq2 calibrated knobs: enforce, tcp-action 2,
     tls-action 3, tls-port 8443, soft-rl 20/10, audit-mask 31):
     concurrent https-c2 (attack_tls_c2 https-c2, clients 2, duration 12,
     --beacons-per-conn 40) + benign curls: rq2 _curl8443 loop 6x
     (curl --resolve www.victim.local:8443:10.10.2.2 /api/small) + SSE
     curl http://10.10.2.2:8080/sse?events=4 (--max-time 6, frames =
     lines starting "data:"). Stats deltas over the window:
     active_teardown_rst_injected (criterion == 0 recorded),
     soft_rl_throttled (>0 recorded), curl rc200 counts, sse frames>0.
     NO benign_traffic :8080 probe process runs in this window
     (attribution hygiene; the SSE curl is a benign completion
     measurement, not the probe generator).
   - Rescue: [Vanilla kernel, AdvTrain kernel, OG-NoMTD, OG-Bidir]
     slowloris (slowhttptest -H -c150 -i1 -l20) then RUDY
     (slowhttptest -B -c100 -i2 /upload -l20), each with concurrent
     probe (rq2 _probe_argv pattern) via rq2 _live_attack_window:
     probe_success, rst delta (OG only; singles silently drop so
     rst=0 expected), ss established-:8080 max. Detach between models.

D. CHECK 7D1-3 EoT head-to-head: each of the 4 kernel models attached
   in turn; eot_adaptive_attacker --family slowloris --budget B2 and B4
   (duration 12, --model-dir models/phase7d1_live, calibration.json)
   with concurrent probe: eot JSON outcome recorded verbatim (theta,
   objective, simulated, live incl. delivered/asr fields when present),
   stats deltas (rst/tier2_drop/soft), probe_success, dump-delta flagged
   fraction. Escape proxy defined precisely: escape_rate =
   1 - live_flagged_frac_new where live_flagged_frac_new =
   new_flagged/new_flows from the og-dump-flows key-set delta over the
   window (all new flows incl. probe flows, NOT eot-tagged flows --
   window-level proxy only). Compound (OG-Bidir only): eot slowloris B2
   + hping3 -A --rand-source concurrent (rq2 pattern: -i u200 -p 8080 so
   the flood is bounded): unsolicited_ack_filtered delta,
   syn_stateless_passed delta, flow_creates delta, probe.

E. CHECK 7D1-4 mimicry fixed: worker copy in THIS file (rq2 worker
   patched): the HTTP response reader wraps header/body recv loops so
   timeout/reset returns (status_or_None, partial_body) instead of
   raising. Run vs OG-Bidir attached and vs Vanilla kernel attached:
   35 clean GETs then 80 x 0.25s drip; og-dump-flows --table combined;
   flow found by worker src_port (max pkt_count among matches);
   epoch_id, outcome, stats deltas recorded. Criterion recorded:
   epoch_id >= 1 AND outcome != setup_error (worker error field None).

F. Receipts + exit: exit 0 iff captures complete + disjoint pass +
   parity 0 mismatches + 7D1-2 rst==0 criterion + 7D1-4 epoch>=1 for
   OG-Bidir (no setup_error) + live sections recorded AND every other
   recorded criterion passes (offline og_bidir FPR<=0.05; probe>=0.8 for
   the defended OG models -- scope defined in the criteria block:
   OG-NoMTD/OG-Bidir rescue probes and OG-Bidir EoT/compound probes;
   Vanilla/AdvTrain probe values are recorded comparison data, not
   gates). soft_rl_throttled>0 is a recorded measurement field (its
   pass value is in the criteria block with in_exit_gate=false).
   Every subprocess timeout-bounded; finally detach + pins-gone
   verification. Rule 9: WSL2 veth/NetNS generic SKB XDP+TC on veth_vic;
   no native/line-rate claim. Authoring-time check: py_compile only.
"""

import argparse
import csv
import importlib.util
import json
import re
import shutil
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = Path(__file__).resolve()
MODEL_DIR = REPO / "models" / "phase7d1_live"
GOLDEN_CSV = REPO / "datasets" / "phase7d1_golden_v2.csv"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7d1-live-align.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7d1-live-align-summary.txt"
LOG_DIR = Path("/tmp/og_testbed")
RULE9_DISCLAIMER = ("Environment disclaimer (Rule 9): results were obtained "
                    "under WSL2 using veth/NetNS with generic SKB-mode XDP+TC on veth_vic "
                    "in og_vic; no line-rate or native-XDP claim is made.")
FPR_CRITERION_MAX = 0.05
PROBE_CRITERION_MIN = 0.8
BENCH_REPEATS = 100000
BENCH_TRIALS = 3


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rq2 = _load_module("og_phase7c_live_rq2_7d1", REPO / "experiments" / "run_phase7c_live_rq2.py")
rq1 = _load_module("og_phase7c_pcap_rq1_7d1", REPO / "experiments" / "run_phase7c_pcap_rq1.py")
ot = rq2.ot
sh = rq2.sh
PY = rq2.PY
LOADER = rq2.LOADER
T1_OBJ = rq2.T1_OBJ
T2_OBJ = rq2.T2_OBJ
EG_OBJ = rq2.EG_OBJ
PIN_DIR = rq2.PIN_DIR
VIC = rq2.VIC
ATT = rq2.ATT
VIC_IF = rq2.VIC_IF
ATT_IP = rq2.ATT_IP
VIC_IP = rq2.VIC_IP
SEEDS = rq2.SEEDS
VANILLA_OBJ = rq2.DATA_PLANE / "vanilla_xdp.bpf.o"
NOOP_OBJ = rq2.DATA_PLANE / "xdp_pass_noop.bpf.o"


def _phase7d1_log_path(tag):
    rq2.LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(tag or "cmd"))[:80]
    return rq2.LOG_DIR / ("phase7d1_%s.log" % safe)


def dump_flows_7d1(tag, table="flow"):
    """rq2 dump_flows variant: --table parameter + phase7d1 dump prefix."""
    rq2.LOG_DIR.mkdir(parents=True, exist_ok=True)
    out_path = str(rq2.LOG_DIR / ("phase7d1_dump_%s.csv" % tag))
    argv = [str(LOADER), "og-dump-flows", PIN_DIR, out_path, "--table", str(table)]
    cap = rq2.run_capture(argv, timeout=60, log_tag="dump-%s" % tag)
    rows, header = [], []
    p = Path(out_path)
    if cap["rc"] == 0 and p.exists():
        with p.open(newline="", encoding="utf-8", errors="replace") as fh:
            rdr = csv.DictReader(fh)
            header = rdr.fieldnames or []
            for r in rdr:
                rows.append(dict(r))
    rec = {"path": out_path, "argv": argv, "rc": cap["rc"], "timeout": cap["timeout"],
           "table": str(table), "header": header, "row_count": int(len(rows)),
           "stderr_tail": rq2._tail(cap["stderr"], 800)}
    return rec, rows


# Point reused rq2 internals at phase7d1 models/logs/dumps.
rq2.MODEL_DIR = MODEL_DIR
rq2._log_path = _phase7d1_log_path
rq2.dump_flows = dump_flows_7d1


def _safe_detach(tag):
    try:
        return rq2.detach_host(tag=tag)
    except Exception as exc:
        return {"detach_error": "%s: %s" % (type(exc).__name__, exc)}


def _attach_og(model_name, ctx):
    trainer = ctx["trainers"][model_name]
    thr = int(getattr(trainer, "tier2_threshold_", 0))
    sticky = int(getattr(trainer, "sticky_weight_", 30))
    other = int(getattr(trainer, "other_weight_", 10))
    pre = _safe_detach("pre-detach-attach-%s" % model_name)
    rec = rq2.attach_host_live(model_name, ctx["model_paths"][model_name + "_tier1"],
                               ctx["model_paths"][model_name + "_tier2"],
                               int(ctx["shared_min"]), thr, sticky, other)
    rec["pre_detach"] = pre
    rec["kind"] = "og_attach_host"
    rec["thr"] = thr
    rec["sticky"] = sticky
    rec["other"] = other
    return rec


def _attach_vanilla(model_key, csv_path, shared_min):
    pre = _safe_detach("pre-detach-attach-%s" % model_key)
    argv = [str(LOADER), "og-attach-vanilla-host", VIC_IF, str(VANILLA_OBJ),
            str(EG_OBJ), PIN_DIR, "--netns", VIC, "--enforce", "1", "--bidir", "1",
            "--min-pkts", str(int(shared_min)), "--victim-ip", VIC_IP,
            "--model", str(csv_path)]
    cap = rq2.run_capture(argv, timeout=120, log_tag="attach-vanilla-%s" % model_key)
    rec = rq2._parse_attach(cap)
    aj = rec.get("json") or {}
    van = aj.get("vanilla") if isinstance(aj, dict) else None
    rec["model"] = model_key
    rec["kind"] = "og_attach_vanilla_host"
    rec["model_csv"] = str(csv_path)
    rec["vanilla_verifier_processed_insns"] = (
        van.get("verifier_processed_insns") if isinstance(van, dict) else None)
    rec["pre_detach"] = pre
    rec["ok"] = bool(cap["rc"] == 0 and rec.get("tc_attached") is True)
    return rec


def _attach_kernel(model_key, ctx):
    """Attach one of the 4 kernel models. Returns an attach record dict."""
    if model_key in ("og_bidir", "og_unidir", "og_nomtd"):
        return _attach_og(model_key, ctx)
    if model_key in ("vanilla", "advtrain", "costaware_static"):
        return _attach_vanilla(model_key, ctx["model_paths"][model_key],
                               int(ctx["shared_min"]))
    raise ValueError("unknown kernel model %r" % model_key)


KERNEL_MODEL_ORDER = ["vanilla", "advtrain", "og_nomtd", "og_bidir"]


# ---------------------------------------------------------------- capture (A)

def _override_kernel_expert_ids(split_arrays, rows):
    """Prefer kernel expert_id from ringbuf rows; sha fallback otherwise.

    build_split_arrays already filled sha-fallback ids via
    _expert_from_key; rows align 1:1 with the arrays (same order).
    """
    experts = np.asarray(split_arrays["expert_ids"]).copy()
    n_kernel = 0
    n_fallback = 0
    for i, r in enumerate(rows or []):
        raw = r.get("expert_id") if isinstance(r, dict) else None
        ok = False
        if raw is not None and str(raw).strip() != "":
            try:
                v = int(float(raw))
                if 0 <= v <= 2:
                    experts[i] = int(v)
                    ok = True
            except (TypeError, ValueError):
                ok = False
        if ok:
            n_kernel += 1
        else:
            n_fallback += 1
    split_arrays["expert_ids"] = experts
    split_arrays["expert_id_source"] = {
        "kernel_expert_id_rows": int(n_kernel),
        "sha_fallback_rows": int(n_fallback),
        "method": ("row.get('expert_id') from og-read-ringbuf --out-csv when "
                   "present and in 0..2, else sha256(family|src|sport|dst|dport|proto)[:8] %% 3"),
    }
    return split_arrays


def _save_golden_7d1(golden_rows):
    GOLDEN_CSV.parent.mkdir(parents=True, exist_ok=True)
    header = list(ot.FEATURE_NAMES) + ["label", "family", "subgroup", "window_id",
                                       "src_ip", "src_port", "dst_ip", "dst_port",
                                       "proto", "expert_id"]
    n_kernel = 0
    with open(GOLDEN_CSV, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        for r in golden_rows:
            tup = rq2._flow_tuple(r)
            raw = r.get("expert_id") if isinstance(r, dict) else None
            exp = None
            if raw is not None and str(raw).strip() != "":
                try:
                    v = int(float(raw))
                    if 0 <= v <= 2:
                        exp = int(v)
                        n_kernel += 1
                except (TypeError, ValueError):
                    exp = None
            if exp is None:
                exp = rq2._expert_from_key(str(r.get("_family", "")), tup)
            row = [rq2._as_int(r.get("feat_%d" % j, 0)) for j in range(18)]
            row += [rq2._as_int(r.get("_y", 0)), str(r.get("_family", "")),
                    str(r.get("_subgroup", "")), str(r.get("_window_id", "")),
                    tup[0], tup[1], tup[2], tup[3], tup[4], exp]
            w.writerow(row)
    return {"path": str(GOLDEN_CSV), "exists": bool(GOLDEN_CSV.is_file()),
            "sha256": rq2._sha256_file(GOLDEN_CSV) if GOLDEN_CSV.is_file() else None,
            "rows": int(len(golden_rows)),
            "kernel_expert_id_rows": int(n_kernel),
            "sha_fallback_rows": int(len(golden_rows) - n_kernel),
            "unique_flow_tuples": int(len({rq2._flow_tuple(r) for r in golden_rows}))}


def run_captures_7d1(receipt, collected):
    """Section A capture loop (rq2 primitives; own golden path/experts)."""
    cap_models = rq2._find_capture_models()
    section = {"capture_models": cap_models, "windows": {}, "splits": {},
               "method": ("ringbuf --out-csv horizon snapshots in capture mode "
                          "(enforce=0 capture_horizons=1 min_pkts=5, throwaway "
                          "phase5b attach via rq2 attach_host_capture); labels = window "
                          "ground truth; rq2 capture_session per window"),
               "chaos_seed_note": ("live_multi_benign --noise has no separate "
                                   "seed arg; noise windows use the split seed; "
                                   "canonical chaos seed 611953 unused for any "
                                   "generator (documented)"),
               "golden_note": ("golden recaptured with fixed registry seeds for "
                               "self-containment; written to datasets/phase7d1_golden_v2.csv, "
                               "never used in training/calibration/eval decisions"),
               "slowread_and_feedback_note": ("slowhttptest -X (SlowRead) and "
                                              "live-feedback adaptive C2 not "
                                              "used anywhere (held out Wave 4)")}
    receipt["capture"] = section
    if not cap_models["chosen"]:
        section["status"] = "blocked_missing_phase5b_models"
        section["complete"] = False
        print("phase7d1-align: BLOCKED capture models missing", flush=True)
        return False, {}
    section["attach"] = rq2.attach_host_capture(cap_models["tier1"], cap_models["tier2"])
    if not section["attach"].get("ok"):
        section["status"] = "blocked_attach_failed"
        section["complete"] = False
        print("phase7d1-align: BLOCKED capture attach failed", flush=True)
        return False, {}
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    all_ok = True
    total_windows = 0
    for split in ("train", "cal", "golden", "eval"):
        for win in rq2.windows_for_split(split):
            total_windows += 1
            try:
                rec = rq2.capture_session(win, collected)
            except Exception as exc:
                rec = {"window_id": win["window_id"], "split": split,
                       "error": "%s: %s" % (type(exc).__name__, exc), "ok": False}
                print("phase7d1-align: capture %s EXC %s" % (win["window_id"], rec["error"]),
                      flush=True)
            section["windows"][win["window_id"]] = rec
            all_ok = bool(all_ok and rec.get("ok"))
            time.sleep(2.0)
    splits = {}
    for split in ("train", "cal", "golden", "eval"):
        arr = rq2.build_split_arrays(collected, split)
        arr = _override_kernel_expert_ids(arr, collected.get(split, []) or [])
        splits[split] = arr
        section["splits"][split] = {k: v for k, v in arr.items()
                                    if k not in ("X", "y", "expert_ids", "families",
                                                 "subgroups", "flow_keys", "window_ids")}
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
        return [(w, t) for (w, t) in zip(splits[split_name]["window_ids"],
                                         splits[split_name]["flow_keys"])]

    section["disjoint_key_semantics"] = ("flow instances keyed by (capture window_id, 5-tuple); "
                                         "raw 5-tuple overlaps in split_key_overlaps are ephemeral "
                                         "port reuse across separate capture windows, not instance leakage")
    try:
        rq2.REGISTRY.assert_distinct_seeds()
        sh.assert_disjoint_flow_splits(_instance_keys("train"), _instance_keys("cal"),
                                       _instance_keys("golden"), _instance_keys("eval"))
        disjoint_pass = True
    except ValueError as exc:
        disjoint_error = str(exc)
    section["disjoint"] = {"pass": bool(disjoint_pass), "error": disjoint_error,
                           "seeds": dict(SEEDS),
                           "note": ("assert_disjoint_flow_splits runs on (window_id, 5-tuple) "
                                    "instance keys; split_key_overlaps above are raw 5-tuple "
                                    "overlaps from ephemeral port reuse across separate capture "
                                    "windows, reported as-is")}
    golden_rec = _save_golden_7d1(collected.get("golden", []) or [])
    section["golden_csv"] = golden_rec
    receipt["golden"] = {"csv": golden_rec,
                         "note": "sealed; never used in training/calibration/eval decisions"}
    classes_ok = all(splits[s]["n_benign_rows"] > 0 and splits[s]["n_attack_rows"] > 0
                     for s in ("train", "cal", "eval"))
    section["windows_total"] = int(total_windows)
    section["windows_ok"] = int(sum(1 for r in section["windows"].values() if r.get("ok")))
    section["complete"] = bool(all_ok and classes_ok)
    section["status"] = "complete" if section["complete"] else "incomplete"
    print("phase7d1-align: captures complete=%s disjoint=%s overlaps=%s"
          % (section["complete"], disjoint_pass, overlaps), flush=True)
    return bool(section["complete"]), splits


# ---------------------------------------------------------------- training (A)

def train_models_7d1(splits):
    """6 models, rq1 recipes (AdvTrain CLEAN-only robust), shared gate."""
    tr, ca = splits["train"], splits["cal"]
    Xtr, ytr, exptr, famtr = tr["X"], tr["y"], tr["expert_ids"], tr["families"]
    Xcal, ycal, expcal, famcal = ca["X"], ca["y"], ca["expert_ids"], ca["families"]
    cal_keys = [str(k) for k in ca["flow_keys"]]
    trainers, training_rec = {}, {}
    for name, bidir_flag, mtd_flag in rq2.OG_SPECS:
        trainer = ot.OrthoGuardTrainer(bidir=bidir_flag, mtd=mtd_flag)
        trainer.fit(Xtr, ytr, exptr, famtr)
        trainers[name] = trainer
        training_rec[name] = {"kind": "ortho_guard_trainer", "bidir": bool(bidir_flag),
                              "mtd": bool(mtd_flag), "train_rows": int(len(ytr)),
                              "stats": trainer.stats_,
                              "tier1_used_features": rq2._used_feats(trainer.tier1_nodes),
                              "expert_used_features": {str(e): rq2._used_feats(trainer.tier2_by_expert[e]) for e in range(3)}}
        print("phase7d1-align: trained %s tier1_nodes=%d experts=%s"
              % (name, len(trainer.tier1_nodes), training_rec[name]["stats"].get("expert_nodes")), flush=True)
    calib_all = {"models": {}}
    bidir_trainer = trainers["og_bidir"]
    min_before = int(getattr(bidir_trainer, "min_pkts_to_eval_", 4))
    cal_bidir = bidir_trainer.calibrate(Xcal, ycal, famcal, expcal, flow_keys=cal_keys)
    shared_min = int(getattr(bidir_trainer, "min_pkts_to_eval_",
                             cal_bidir.get("min_pkts_to_eval", 4) if isinstance(cal_bidir, dict) else 4))
    calib_all["shared_min_pkts"] = int(shared_min)
    calib_all["models"]["og_bidir"] = rq1._og_calibration_record(bidir_trainer, cal_bidir, min_before)
    calib_all["models"]["og_bidir"]["min_pkts_used"] = int(shared_min)
    for name in ("og_unidir", "og_nomtd"):
        trainer = trainers[name]
        mb = int(getattr(trainer, "min_pkts_to_eval_", 4))
        cal_ret = trainer.calibrate(Xcal, ycal, famcal, expcal, flow_keys=cal_keys)
        rec = rq1._og_calibration_record(trainer, cal_ret, mb)
        trainer.min_pkts_to_eval_ = int(shared_min)
        rec["min_pkts_forced_to_shared"] = int(shared_min)
        rec["min_pkts_used"] = int(shared_min)
        calib_all["models"][name] = rec
    print("phase7d1-align: shared min_pkts=%d (og_bidir calibration)" % shared_min, flush=True)
    trees = {}
    vanilla = ot.train_single_tree(Xtr, ytr, allowed_features=list(range(12)),
                                   max_depth_edges=8, lam=0.0, robust=False)
    trees["vanilla"] = vanilla
    training_rec["vanilla"] = {"kind": "single_tree", "allowed_features": list(range(12)),
                               "lam": 0.0, "robust": False, "train_rows": int(len(ytr)),
                               "augmented_rows": 0, "node_count": int(len(vanilla.nodes_)),
                               "used_internal_features": rq2._used_feats(vanilla.nodes_)}
    # AdvTrain 7D-1 fix (rq1 recipe): robust-split tree on CLEAN rows only.
    # NO perturbed-augmented copies (rq2 7C augmented poisoned benign leaves
    # -> flat tau sweep / infeasible FPR). advtrain_copy_weight kept 0.0.
    adv = ot.train_single_tree(Xtr, ytr, allowed_features=list(range(12)),
                               max_depth_edges=8, lam=1.5, robust=True)
    trees["advtrain"] = adv
    training_rec["advtrain"] = {"kind": "single_tree_robust_clean",
                                "allowed_features": list(range(12)), "lam": 1.5, "robust": True,
                                "advtrain_copy_weight": 0.0, "n_clean": int(len(ytr)),
                                "n_copies": 0, "train_rows": int(len(ytr)),
                                "augmented_rows": 0, "node_count": int(len(adv.nodes_)),
                                "used_internal_features": rq2._used_feats(adv.nodes_),
                                "note": ("CLEAN-only robust (no augmentation); the "
                                         "augmented-copy recipe from phase7c live rq2 is "
                                         "intentionally NOT used here (7D-1 fix)")}
    cost = ot.train_single_tree(Xtr, ytr, allowed_features=list(range(18)),
                                max_depth_edges=8, lam=1.5, robust=True)
    trees["costaware_static"] = cost
    training_rec["costaware_static"] = {"kind": "single_tree", "allowed_features": list(range(18)),
                                        "lam": 1.5, "robust": True, "train_rows": int(len(ytr)),
                                        "augmented_rows": 0, "node_count": int(len(cost.nodes_)),
                                        "used_internal_features": rq2._used_feats(cost.nodes_)}
    for name in rq2.SINGLE_SPECS:
        tau_rec = rq1._calibrate_single_and_relabel(trees[name], Xcal, ycal, shared_min)
        tau_rec["min_pkts_used"] = int(shared_min)
        tau_rec["node_count"] = int(len(trees[name].nodes_))
        if name == "advtrain":
            tau_rec["advtrain_copy_weight"] = 0.0
            tau_rec["n_clean"] = int(len(ytr))
            tau_rec["n_copies"] = 0
        calib_all["models"][name] = tau_rec
        print("phase7d1-align: baseline %s tau=%.2f cal_fpr=%.4f feasible=%s"
              % (name, tau_rec["tau"], tau_rec["cal_fpr"], tau_rec["tau_chosen_feasible_fpr"]), flush=True)
    # eot-facing calibration.json shape: {"bidir": {...}} read by eot main().
    for name in ("og_bidir", "og_unidir", "og_nomtd"):
        trainer = trainers[name]
        cal = rq2._as_dict(trainer.calibration_)
        key = name[3:]
        calib_all[key] = {
            "min_pkts_to_eval": int(shared_min),
            "tier2_vote_threshold": int(getattr(trainer, "tier2_threshold_",
                                                cal.get("tier2_vote_threshold", 0))),
            "sticky_weight_x10": int(cal.get("sticky_weight_x10",
                                             getattr(trainer, "sticky_weight_", 20))),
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
        json.dump(rq2._jsonable(calib_all), fh, indent=2, sort_keys=True)
        fh.write("\n")
    saved = {}
    for key, value in list(model_paths.items()) + [("calibration_json", str(calib_path))]:
        p = Path(value)
        saved[key] = {"path": str(p), "exists": bool(p.is_file()),
                      "size_bytes": int(p.stat().st_size) if p.is_file() else None,
                      "sha256": rq2._sha256_file(p) if p.is_file() else None}
    return {"trainers": trainers, "trees": trees, "calibration": calib_all,
            "shared_min": int(shared_min), "model_paths": model_paths,
            "training_rec": training_rec, "models_saved": saved,
            "calibration_path": str(calib_path)}


# ---------------------------------------------------------------- bench (B)

def _median_or_none(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return float(np.median(np.asarray(vals, dtype=np.float64)))


def _find_seed(pool, tier1_nodes, shared_min, want_label, want_t1):
    X = np.asarray(pool["X"])
    y = np.asarray(pool["y"]).reshape(-1)
    for i in range(len(y)):
        if int(y[i]) != int(want_label):
            continue
        if int(X[i, ot.IDX_WIN_PKTS]) < int(shared_min):
            continue
        if int(ot.eval_tier1_nodes(tier1_nodes, X[i])) != int(want_t1):
            continue
        return int(i)
    return None


def _seed_meta(pool, idx, source_label):
    if idx is None:
        return {"seed_row_found": False, "seed_row_index": None,
                "seed_source": source_label}
    X = np.asarray(pool["X"])
    y = np.asarray(pool["y"]).reshape(-1)
    experts = np.asarray(pool["expert_ids"]).reshape(-1)
    fams = list(pool.get("families") or [])
    return {"seed_row_found": True, "seed_row_index": int(idx),
            "seed_source": source_label,
            "seed_pkt_count": int(X[idx, ot.IDX_WIN_PKTS]),
            "seed_srv_pkts": int(X[idx, 15]),
            "seed_srv_bytes": int(X[idx, 16]),
            "seed_mean_pkt_len": int(X[idx, 2]),
            "seed_expert_id": int(experts[idx]),
            "seed_label": int(y[idx]),
            "seed_family": str(fams[idx]) if idx < len(fams) else ""}


def _write_seed_csv(pool, idx, kind):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path = LOG_DIR / ("phase7d1_bench_seed_%s.csv" % kind)
    X = np.asarray(pool["X"])
    y = np.asarray(pool["y"]).reshape(-1)
    experts = np.asarray(pool["expert_ids"]).reshape(-1)
    fams = list(pool.get("families") or [])
    keys = list(pool.get("flow_keys") or [])
    fk = keys[idx] if idx < len(keys) else ("", 0, "", 0, 0)
    header = (list(ot.FEATURE_NAMES)
              + ["expert_id", "label", "family", "src_ip", "dst_ip",
                 "src_port", "dst_port", "proto"])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        # fk tuple = (src_ip, src_port, dst_ip, dst_port, proto)
        w.writerow([int(v) for v in X[idx]]
                   + [int(experts[idx]), int(y[idx]),
                      str(fams[idx]) if idx < len(fams) else "",
                      str(fk[0]), str(fk[2]), str(fk[1]), str(fk[3]),
                      str(fk[4])])
    return path


def _run_bench_trials(cmd, trials, log_prefix, timeout=300):
    out = []
    for t in range(int(trials)):
        cap = rq2.run_capture(cmd, timeout=int(timeout),
                              log_tag="%s-t%d" % (log_prefix, t))
        pj = rq2._parse_json_maybe(cap["stdout"])
        if not isinstance(pj, dict):
            pj = {}
        out.append({"trial": int(t), "argv": cap["argv"], "rc": cap["rc"],
                    "timeout": cap["timeout"], "log": cap.get("log"),
                    "tier2_execs": pj.get("tier2_execs"),
                    "tier1_fast_pass": pj.get("tier1_fast_pass"),
                    "tier1_escalate_t2": pj.get("tier1_escalate_t2"),
                    "duration_ns_per_pkt": pj.get("duration_ns_per_pkt"),
                    "wall_ns_per_pkt": pj.get("wall_ns_per_pkt"),
                    "kernel_duration_ns_per_pkt": pj.get("kernel_duration_ns_per_pkt"),
                    "verifier_counts": {k: (pj.get(k) or {}).get("verifier_processed_insns")
                                        if isinstance(pj.get(k), dict) else None
                                        for k in ("tier1", "tier2")},
                    "json": rq2._trim_obj(pj),
                    "stderr_tail": rq2._tail(cap["stderr"], 800)})
    return out


def _bench_section(ctx, splits):
    bench = {"repeats": int(BENCH_REPEATS), "trials_per_seeded_mode": int(BENCH_TRIALS),
             "method": ("og-bench seeded: in-script search of the recaptured golden pool "
                        "(benign label0/tier1==0 fast seed; attack label1/tier1==2 uncertain "
                        "seed escalating to tier2) written as single-row --input-flows CSVs; "
                        "legacy bench for vanilla/noop objects"),
             "seed_selection": {}}
    try:
        pool = splits["golden"]
        tier1_nodes = ctx["trainers"]["og_bidir"].tier1_nodes
        shared = int(ctx["shared_min"])
        fast_idx = _find_seed(pool, tier1_nodes, shared, 0, 0)
        slow_idx = _find_seed(pool, tier1_nodes, shared, 1, 2)
        fast_meta = _seed_meta(pool, fast_idx, "golden_pool_phase7d1")
        slow_meta = _seed_meta(pool, slow_idx, "golden_pool_phase7d1")
        bench["seed_selection"] = {"fast": fast_meta, "slow": slow_meta}

        def _og_bench_seeded(mode, kind, idx, meta):
            cmd = [str(LOADER), "og-bench", str(T1_OBJ), str(T2_OBJ),
                   "--tier1-model", ctx["model_paths"]["og_bidir_tier1"],
                   "--tier2-model", ctx["model_paths"]["og_bidir_tier2"],
                   "--mode", mode, "--repeats", str(BENCH_REPEATS)]
            meta2 = dict(meta)
            if idx is None:
                meta2["input_flows_note"] = ("no seed row found in golden pool; og-bench run "
                                             "unseeded (loader default profile), seed_row_found=false")
            else:
                input_flows = str(_write_seed_csv(pool, idx, kind))
                cmd += ["--input-flows", input_flows,
                        "--seed-pkt-count", str(meta["seed_pkt_count"]),
                        "--seed-srv-pkts", str(meta["seed_srv_pkts"]),
                        "--seed-srv-bytes", str(meta["seed_srv_bytes"]),
                        "--seed-pkt-len", str(meta["seed_mean_pkt_len"])]
                meta2["input_flows"] = input_flows
            trials = _run_bench_trials(cmd, BENCH_TRIALS, "bench-og-%s" % mode)
            t2 = [t.get("tier2_execs") if isinstance(t.get("tier2_execs"), (int, float)) else None
                  for t in trials]
            res = {"bench_mode": mode, "cmd": cmd, "trials": trials,
                   "tier2_execs_trials": t2,
                   "tier2_execs_median": _median_or_none(
                       [v for v in t2 if v is not None]),
                   "duration_ns_per_pkt_median": _median_or_none(
                       [t.get("duration_ns_per_pkt") for t in trials
                        if isinstance(t.get("duration_ns_per_pkt"), (int, float))]),
                   "wall_ns_per_pkt_median": _median_or_none(
                       [t.get("wall_ns_per_pkt") for t in trials
                        if isinstance(t.get("wall_ns_per_pkt"), (int, float))])}
            res.update(meta2)
            return res

        bench["og_fast"] = _og_bench_seeded("fast_pass", "fast", fast_idx, fast_meta)
        bench["og_slow"] = _og_bench_seeded("slow_tier2", "slow", slow_idx, slow_meta)
        fmed = bench["og_fast"].get("tier2_execs_median")
        bench["og_fast"]["check_tier2_execs_equals_zero"] = (
            None if fmed is None else bool(float(fmed) == 0.0))
        smed = bench["og_slow"].get("tier2_execs_median")
        bench["og_slow"]["check_tier2_execs_equals_repeats"] = (
            None if smed is None else bool(float(smed) == float(BENCH_REPEATS)))
    except Exception as exc:
        bench["seeded_error"] = "%s: %s" % (type(exc).__name__, exc)
        for mode in ("og_fast", "og_slow"):
            bench.setdefault(mode, {"error": bench["seeded_error"]})
    for label, obj, extra in (("vanilla", VANILLA_OBJ,
                               ["--model", ctx["model_paths"]["vanilla"]]),
                              ("noop", NOOP_OBJ, [])):
        try:
            cmd = [str(LOADER), "bench", str(obj)] + list(extra) + [
                "--repeats", str(BENCH_REPEATS)]
            trials = _run_bench_trials(cmd, 1, "bench-legacy-%s" % label)
            t0 = trials[0] if trials else {}
            bench[label] = {"cmd": cmd, "trials": trials, "rc": t0.get("rc"),
                            "duration_ns_per_pkt": t0.get("duration_ns_per_pkt"),
                            "wall_ns_per_pkt": t0.get("wall_ns_per_pkt"),
                            "kernel_duration_ns_per_pkt": t0.get("kernel_duration_ns_per_pkt"),
                            "verifier_processed_insns": (t0.get("json") or {}).get("verifier_processed_insns")
                            if isinstance(t0.get("json"), dict) else None}
        except Exception as exc:
            bench[label] = {"error": "%s: %s" % (type(exc).__name__, exc)}
    bench["recorded_complete"] = bool(all(k in bench for k in
                                          ("og_fast", "og_slow", "vanilla", "noop")))
    return bench


# ---------------------------------------------------------------- live benign (B)

def _offload_record(model_key, sd):
    sd = rq2._as_dict(sd)
    fp = rq2._as_int(sd.get("tier1_fast_pass"), 0)
    if model_key.startswith("og_"):
        esc = rq2._as_int(sd.get("tier1_escalate_t2"), 0)
        denom = fp + esc
        return {"packet_frac": (float(fp) / float(denom) if denom > 0 else None),
                "method": ("OG: tier1_fast_pass_delta/(tier1_fast_pass_delta+"
                           "tier1_escalate_t2_delta)"),
                "tier1_fast_pass_delta": int(fp), "tier1_escalate_t2_delta": int(esc)}
    fd = rq2._as_int(sd.get("tier1_fast_drop"), 0)
    denom = fp + fd
    return {"packet_frac": (float(fp) / float(denom) if denom > 0 else None),
            "method": ("single-tree kernel: vanilla leaf0 resolutions counted in "
                       "tier1_fast_pass, leaf1 in tier1_fast_drop (vanilla_xdp.bpf.c "
                       "K2 metrics mapping, enforce mode); offload = "
                       "fast_pass/(fast_pass+fast_drop); tier1_escalate_t2 has no "
                       "single-tree equivalent (no tier2 tail call)"),
            "tier1_fast_pass_delta": int(fp), "tier1_fast_drop_delta": int(fd)}


def _check_live_benign(ctx, offline_rec):
    live = {"models": {}, "subgroups": list(rq2.BENIGN_SUBGROUPS_LIVE)}
    all_complete = True
    for model_key in ("og_bidir", "vanilla", "advtrain"):
        attach = _attach_kernel(model_key, ctx)
        mrec = {"attach": attach, "benign": {}, "shared_min_pkts": int(ctx["shared_min"])}
        live["models"][model_key] = mrec
        if not attach.get("ok"):
            mrec["status"] = "attach_failed"
            all_complete = False
            mrec["detach"] = _safe_detach("detach-benign-%s-fail" % model_key)
            print("phase7d1-align: benign %s ATTACH FAILED" % model_key, flush=True)
            continue
        mrec["status"] = "attached"
        model_complete = True
        for subgroup in rq2.BENIGN_SUBGROUPS_LIVE:
            try:
                wrec = rq2._live_benign_window(model_key, subgroup, offline_rec)
            except Exception as exc:
                wrec = {"window_id": "live_%s_%s" % (model_key, subgroup),
                        "error": "%s: %s" % (type(exc).__name__, exc), "recorded": True}
                model_complete = False
            dd = rq2._as_dict(wrec.get("dump_delta"))
            wrec["live_fpr_proxy"] = dd.get("live_flagged_frac_new")
            wrec["live_fpr_proxy_method"] = dd.get("method")
            wrec["live_offload"] = _offload_record(model_key, wrec.get("stats_delta"))
            if "stats_delta" not in wrec:
                model_complete = False
            mrec["benign"][subgroup] = wrec
            print("phase7d1-align: benign %s %s completion=%s p95=%s fpr_proxy=%s offload=%s"
                  % (model_key, subgroup,
                     rq2._as_dict(wrec.get("generator")).get("completion_rate"),
                     rq2._as_dict(wrec.get("generator")).get("p95_ms"),
                     wrec.get("live_fpr_proxy"),
                     wrec["live_offload"].get("packet_frac")), flush=True)
            time.sleep(2.0)
        mrec["detach"] = _safe_detach("detach-benign-%s" % model_key)
        mrec["recorded_complete"] = bool(model_complete and
                                         len(mrec["benign"]) == len(rq2.BENIGN_SUBGROUPS_LIVE))
        all_complete = bool(all_complete and mrec["recorded_complete"])
    live["recorded_complete"] = bool(all_complete)
    return live


# ---------------------------------------------------------------- 7D1-2 (C)

def _sse_curl(tag):
    argv = ["curl", "-sk", "--max-time", "6", "-N",
            "http://%s:8080/sse?events=4" % VIC_IP]
    cap = rq2.run_capture(argv, ns=ATT, timeout=20, log_tag="sse-curl-%s" % tag)
    body = cap["stdout"] or ""
    lines = [ln for ln in body.splitlines() if ln.strip()]
    frames = int(sum(1 for ln in lines if ln.lstrip().startswith("data:")))
    return {"stage": tag, "argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
            "frames_data_lines": int(frames), "frames_gt0": bool(frames > 0),
            "body_bytes": int(len(body)), "line_count": int(len(lines)),
            "stdout_tail": rq2._tail(body, 800),
            "stderr_tail": rq2._tail(cap["stderr"], 600),
            "method": ("frames = lines starting 'data:' in curl stdout "
                       "(--max-time 6, -N unbuffered)")}


def _check_8443(ctx):
    rec = {"method": ("OG-Bidir attached (rq2 calibrated attach_host_live knobs); concurrent "
                      "https-c2 clients2 duration12 beacons-per-conn40 + 6x curl :8443 "
                      "(--resolve www.victim.local:8443:10.10.2.2 /api/small) + SSE curl "
                      ":8080/sse?events=4 max-time 6; NO benign_traffic :8080 probe process "
                      "in this window (attribution hygiene)")}
    attach = _attach_og("og_bidir", ctx)
    rec["attach"] = attach
    if not attach.get("ok"):
        rec["status"] = "attach_failed"
        rec["recorded_complete"] = False
        rec["detach"] = _safe_detach("detach-8443-fail")
        return rec
    out_json = LOG_DIR / "phase7d1_agent_7d1_8443_c2.json"
    try:
        out_json.unlink()
    except OSError:
        pass
    c2_h = None
    curls = []
    sse = None
    try:
        sse = _sse_curl("7d1_8443_sse")  # :8080 SSE before snapshot (attribution hygiene)
        stats_before, _sb = rq2.get_stats()
        _db_rec, dump_b_rows = rq2.dump_flows("7d1_8443_before")
        c2_argv = rq2._tls_c2_argv(12.0, int(SEEDS["eval"]), clients=2,
                                   out_json=out_json)
        c2_h = rq2.start_bg(c2_argv, ns=ATT, tag="7d1-8443-c2")
        rec["c2_argv"] = c2_h["cmd"]
        for i in range(6):
            curls.append(rq2._curl8443("7d1_8443_curl_%d" % i))
            time.sleep(0.5)
        c2_wait = rq2.wait_bg(c2_h, timeout=75)
        rec["c2_wait"] = c2_wait
        c2_h = None
        time.sleep(0.5)
        stats_after, _sa = rq2.get_stats()
        _da_rec, dump_a_rows = rq2.dump_flows("7d1_8443_after")
        parsed = rq2._parse_output_json(str(out_json), "")
        sd = rq2.stats_deltas(stats_before, stats_after)
        rec.update({"c2_result": rq2._agent_summary(parsed),
                    "curls": curls, "sse": sse, "stats_delta": sd,
                    "dump_delta": rq2.dump_delta(dump_b_rows, dump_a_rows),
                    "status": "recorded"})
        rec["curl_rc200_count"] = int(sum(1 for c in curls if c.get("ok200")))
        rec["curl_total"] = int(len(curls))
        rec["rst_delta"] = sd.get("active_teardown_rst_injected")
        rec["soft_rl_throttled_delta"] = sd.get("soft_rl_throttled")
        rec["criterion_rst_eq_0_pass"] = bool(rec["rst_delta"] == 0)
        rec["soft_gt0_recorded"] = bool((rec["soft_rl_throttled_delta"] or 0) > 0)
        rec["recorded_complete"] = bool("stats_delta" in rec and len(curls) == 6)
        print("phase7d1-align: 8443 rst_delta=%s soft=%s curl200=%d sse_frames=%s"
              % (rec["rst_delta"], rec["soft_rl_throttled_delta"],
                 rec["curl_rc200_count"],
                 (sse or {}).get("frames_data_lines")), flush=True)
    except Exception as exc:
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
        rec["recorded_complete"] = False
    finally:
        if c2_h is not None:
            try:
                rec["c2_wait_cleanup"] = rq2.wait_bg(c2_h, timeout=30)
            except Exception:
                rq2.stop_bg(c2_h, timeout=10)
        rec.setdefault("curls", curls)
        rec.setdefault("sse", sse)
        rec["detach"] = _safe_detach("detach-8443")
    return rec


def _check_rescue(ctx):
    rescue = {"models": {}, "attacks": ["slowloris", "rudy"],
              "method": ("per kernel model: slowhttptest slowloris -H -c150 -i1 -l20 then "
                         "RUDY -B -c100 -i2 /upload -l20 (rq2 _live_attack_window argvs, "
                         "recorded verbatim), concurrent benign_traffic --probe-only; "
                         "rst delta from og-stats (OG active teardown; single-tree kernels "
                         "drop silently so rst=0 expected)")}
    all_complete = True
    for model_key in KERNEL_MODEL_ORDER:
        attach = _attach_kernel(model_key, ctx)
        mrec = {"attach": attach, "attacks": {}}
        rescue["models"][model_key] = mrec
        if not attach.get("ok"):
            mrec["status"] = "attach_failed"
            all_complete = False
            mrec["detach"] = _safe_detach("detach-rescue-%s-fail" % model_key)
            print("phase7d1-align: rescue %s ATTACH FAILED" % model_key, flush=True)
            continue
        mrec["status"] = "attached"
        model_complete = True
        for attack in ("slowloris", "rudy"):
            try:
                arec = rq2._live_attack_window(model_key, attack, int(SEEDS["eval"]))
            except Exception as exc:
                arec = {"window_id": "live_%s_atk_%s" % (model_key, attack),
                        "error": "%s: %s" % (type(exc).__name__, exc), "recorded": True}
                model_complete = False
            sd = rq2._as_dict(arec.get("stats_delta"))
            arec["probe_success"] = rq2._as_dict(arec.get("probe")).get("probe_success_http200")
            arec["rst_delta"] = sd.get("active_teardown_rst_injected")
            arec["ss_max"] = rq2._as_dict(arec.get("ss")).get("active_max")
            if "stats_delta" not in arec:
                model_complete = False
            mrec["attacks"][attack] = arec
            print("phase7d1-align: rescue %s %s probe=%s rst=%s tier2_drop=%s ss_max=%s"
                  % (model_key, attack, arec.get("probe_success"), arec.get("rst_delta"),
                     sd.get("tier2_drop"), arec.get("ss_max")), flush=True)
            time.sleep(2.0)
        mrec["detach"] = _safe_detach("detach-rescue-%s" % model_key)
        mrec["recorded_complete"] = bool(model_complete and len(mrec["attacks"]) == 2)
        all_complete = bool(all_complete and mrec["recorded_complete"])
    rescue["recorded_complete"] = bool(all_complete)
    return rescue


# ---------------------------------------------------------------- 7D1-3 (D)

def _eot_window(model_key, budget):
    wid = "7d1_eot_%s_%s" % (model_key, budget)
    out_json = LOG_DIR / ("phase7d1_agent_%s.json" % wid)
    probe_out = LOG_DIR / ("phase7d1_probe_%s.json" % wid)
    for p in (out_json, probe_out):
        try:
            p.unlink()
        except OSError:
            pass
    drain = rq2.wait_ss_low(15.0)
    stats_before, _sb = rq2.get_stats()
    _db_rec, dump_b_rows = rq2.dump_flows(wid + "_before")
    probe_h = rq2.start_bg(rq2._probe_argv(16.0, probe_out), ns=ATT, tag="probe-" + wid)
    eot_h = rq2.start_bg(rq2._eot_argv(budget, int(SEEDS["eval"]), out_json,
                                       duration=12.0, family="slowloris"),
                         ns=ATT, tag="eot-" + wid)
    eot_wait = rq2.wait_bg(eot_h, timeout=120)
    probe_wait = rq2.wait_bg(probe_h, timeout=60)
    time.sleep(0.5)
    stats_after, _sa = rq2.get_stats()
    _da_rec, dump_a_rows = rq2.dump_flows(wid + "_after")
    parsed = rq2._parse_output_json(str(out_json), rq2._read_text_file(eot_h["log_out"]))
    probe = rq2._parse_output_json(str(probe_out), rq2._read_text_file(probe_h["log_out"]))
    dd = rq2.dump_delta(dump_b_rows, dump_a_rows)
    flagged_frac = dd.get("live_flagged_frac_new")
    escape_rate = (None if flagged_frac is None else float(1.0 - float(flagged_frac)))
    pj = rq2._as_dict(parsed)
    live = rq2._as_dict(pj.get("live"))
    psum = rq2._probe_summary(probe)
    return {"window_id": wid, "model": model_key, "budget": budget, "ss_drain": drain,
            "eot_argv": eot_h["cmd"], "eot_wait": eot_wait, "probe_wait": probe_wait,
            "theta": pj.get("theta"), "objective": rq2._trim_obj(pj.get("objective")),
            "simulated": rq2._trim_obj(pj.get("simulated")),
            "live": rq2._trim_obj(live),
            "live_delivered_or_asr": live.get("delivered", live.get("asr_live")),
            "live_keys": sorted(live.keys()),
            "probe": psum,
            "probe_success": psum.get("probe_success_http200"),
            "stats_delta": rq2.stats_deltas(stats_before, stats_after),
            "dump_delta": dd,
            "live_flagged_frac_new": flagged_frac,
            "escape_rate": escape_rate,
            "escape_rate_definition": ("escape_rate = 1 - live_flagged_frac_new, where "
                                       "live_flagged_frac_new = new_flagged/new_flows from "
                                       "the og-dump-flows key-set delta over this window "
                                       "(window-level proxy over ALL new flows incl. probe "
                                       "flows, not eot-tagged flows)")}


def _eot_compound():
    wid = "7d1_eot_compound_og_bidir"
    out_json = LOG_DIR / ("phase7d1_agent_%s.json" % wid)
    probe_out = LOG_DIR / ("phase7d1_probe_%s.json" % wid)
    for p in (out_json, probe_out):
        try:
            p.unlink()
        except OSError:
            pass
    drain = rq2.wait_ss_low(15.0)
    stats_before, _sb = rq2.get_stats()
    _db_rec, dump_b_rows = rq2.dump_flows(wid + "_before")
    hping_ok = bool(shutil.which("hping3"))
    rec = {"window_id": wid, "ss_drain": drain, "hping3_present": hping_ok,
           "method": ("eot slowloris B2 + hping3 -A --rand-source -i u200 -p 8080 "
                      "concurrent (rq2 compound pattern, bounded flood), probe concurrent")}
    probe_h = rq2.start_bg(rq2._probe_argv(16.0, probe_out), ns=ATT, tag="probe-" + wid)
    eot_h = rq2.start_bg(rq2._eot_argv("B2", int(SEEDS["eval"]), out_json,
                                       duration=12.0, family="slowloris"),
                         ns=ATT, tag="eot-" + wid)
    hping_h = None
    if hping_ok:
        hping_h = rq2.start_bg(["hping3", "-A", "--rand-source", "-i", "u200",
                                "-p", "8080", VIC_IP], ns=ATT, tag="hping-" + wid)
        time.sleep(10.0)
        rec["hping3_stop_rc"] = rq2.stop_bg(hping_h, timeout=10)
    eot_wait = rq2.wait_bg(eot_h, timeout=120)
    probe_wait = rq2.wait_bg(probe_h, timeout=60)
    time.sleep(0.5)
    stats_after, _sa = rq2.get_stats()
    _da_rec, dump_a_rows = rq2.dump_flows(wid + "_after")
    parsed = rq2._parse_output_json(str(out_json), rq2._read_text_file(eot_h["log_out"]))
    probe = rq2._parse_output_json(str(probe_out), rq2._read_text_file(probe_h["log_out"]))
    sd = rq2.stats_deltas(stats_before, stats_after)
    pj = rq2._as_dict(parsed)
    psum = rq2._probe_summary(probe)
    rec.update({"eot_argv": eot_h["cmd"], "eot_wait": eot_wait, "probe_wait": probe_wait,
                "hping3_argv": hping_h["cmd"] if hping_h else None,
                "theta": pj.get("theta"),
                "live": rq2._trim_obj(pj.get("live")),
                "probe": psum,
                "probe_success": psum.get("probe_success_http200"),
                "stats_delta": sd,
                "unsolicited_ack_filtered_delta": sd.get("unsolicited_ack_filtered"),
                "syn_stateless_delta": sd.get("syn_stateless_passed"),
                "flow_creates_delta": sd.get("flow_creates"),
                "dump_delta": rq2.dump_delta(dump_b_rows, dump_a_rows)})
    return rec


def _check_eot(ctx):
    section = {"method": ("for each of 4 kernel models attached in turn: eot slowloris "
                         "B2 and B4 (duration 12, --model-dir models/phase7d1_live) with "
                         "concurrent probe; OG-Bidir compound eot B2 + hping3 ACK flood"),
               "models": {}, "compound": {}}
    all_complete = True
    for model_key in KERNEL_MODEL_ORDER:
        attach = _attach_kernel(model_key, ctx)
        mrec = {"attach": attach, "runs": {}}
        section["models"][model_key] = mrec
        if not attach.get("ok"):
            mrec["status"] = "attach_failed"
            all_complete = False
            mrec["detach"] = _safe_detach("detach-eot-%s-fail" % model_key)
            print("phase7d1-align: eot %s ATTACH FAILED" % model_key, flush=True)
            continue
        mrec["status"] = "attached"
        model_complete = True
        for budget in ("B2", "B4"):
            try:
                wrec = _eot_window(model_key, budget)
            except Exception as exc:
                wrec = {"window_id": "7d1_eot_%s_%s" % (model_key, budget),
                        "error": "%s: %s" % (type(exc).__name__, exc)}
                model_complete = False
            sd = rq2._as_dict(wrec.get("stats_delta"))
            wrec["probe_ge_0p8"] = bool((wrec.get("probe_success") or 0.0) >= PROBE_CRITERION_MIN) \
                if wrec.get("probe_success") is not None else None
            mrec["runs"][budget] = wrec
            print("phase7d1-align: eot %s %s probe=%s rst=%s tier2_drop=%s soft=%s escape=%s"
                  % (model_key, budget, wrec.get("probe_success"),
                     sd.get("active_teardown_rst_injected"), sd.get("tier2_drop"),
                     sd.get("soft_rl_throttled"), wrec.get("escape_rate")), flush=True)
            time.sleep(2.0)
        if model_key == "og_bidir":
            try:
                section["compound"] = _eot_compound()
            except Exception as exc:
                section["compound"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
                model_complete = False
            cp = rq2._as_dict(section["compound"])
            print("phase7d1-align: eot compound probe=%s unsol_ack=%s syn_stateless=%s flow_creates=%s"
                  % (cp.get("probe_success"), cp.get("unsolicited_ack_filtered_delta"),
                     cp.get("syn_stateless_delta"), cp.get("flow_creates_delta")), flush=True)
        mrec["detach"] = _safe_detach("detach-eot-%s" % model_key)
        mrec["recorded_complete"] = bool(model_complete and len(mrec["runs"]) == 2)
        all_complete = bool(all_complete and mrec["recorded_complete"])
    if not rq2._as_dict(section.get("compound")):
        all_complete = False
    section["recorded_complete"] = bool(all_complete)
    return section


# ---------------------------------------------------------------- mimicry (E)

def _read_http_response_safe(sock, timeout=10.0):
    """Timeout-safe reader: timeout/reset -> (status_or_None, partial)."""
    sock.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf and len(buf) < 262144:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    except (socket.timeout, TimeoutError, ConnectionResetError, OSError):
        return None, buf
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
        try:
            while len(body) < clen:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, TimeoutError, ConnectionResetError, OSError):
            return status, body[:clen]
        body = body[:clen]
    else:
        sock.settimeout(1.0)
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, TimeoutError, ConnectionResetError, OSError):
            pass
    return status, body


def _mimicry_worker_fixed(argv):
    """rq2 _mimicry_worker copy with the timeout-safe response reader and
    per-GET send-failure tolerance (a gated/reset connection is recorded,
    not raised as setup_error; only bind/connect failures are setup_error).
    Runs in og_att as a subprocess of this script via --mimicry-worker-fixed."""
    p = argparse.ArgumentParser(description="mimicry worker fixed (og_att)")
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
            try:
                sock.sendall(req)
            except OSError:
                statuses.append(None)
                result["gets_failed"] += 1
                break
            st, _b = _read_http_response_safe(sock, timeout=10.0)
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


def _check_mimicry(ctx):
    section = {"method": ("timeout-safe mimicry worker (this file, --mimicry-worker-fixed): "
                         "35 clean GETs then 80x0.25s drip on one keep-alive connection; "
                         "og-dump-flows --table combined; flow located by worker src_port "
                         "(max pkt_count among matches)"),
               "models": {}}
    all_complete = True
    for model_key in ("og_bidir", "vanilla"):
        attach = _attach_kernel(model_key, ctx)
        mrec = {"attach": attach}
        section["models"][model_key] = mrec
        if not attach.get("ok"):
            mrec["status"] = "attach_failed"
            all_complete = False
            mrec["detach"] = _safe_detach("detach-mimicry-%s-fail" % model_key)
            print("phase7d1-align: mimicry %s ATTACH FAILED" % model_key, flush=True)
            continue
        mrec["status"] = "attached"
        try:
            stats_before, _sb = rq2.get_stats()
            _db_rec, dump_b_rows = dump_flows_7d1("7d1_mimicry_%s_before" % model_key,
                                                  table="combined")
            cap = rq2.run_capture(
                [PY, str(SCRIPT_PATH), "--mimicry-worker-fixed", "--host", VIC_IP,
                 "--port", "8080", "--source-ip", ATT_IP, "--gets", "35",
                 "--drip-bytes", "80", "--drip-delay", "0.25"],
                ns=ATT, timeout=180, log_tag="mimicry-fixed-%s" % model_key)
            worker = rq2._parse_json_maybe(cap["stdout"])
            _da_rec, dump_a_rows = dump_flows_7d1("7d1_mimicry_%s_after" % model_key,
                                                  table="combined")
            time.sleep(0.5)
            stats_after, _sa = rq2.get_stats()
            sd = rq2.stats_deltas(stats_before, stats_after)
            sport = rq2._as_int(worker.get("src_port"), None) \
                if isinstance(worker, dict) else None
            row = None
            if sport:
                row = rq2.find_flow(dump_a_rows, ATT_IP, VIC_IP, 8080, src_port=sport)
            epoch = rq2._row_int(row, "epoch_id") if row else None
            outcome = worker.get("outcome") if isinstance(worker, dict) else None
            werr = worker.get("error") if isinstance(worker, dict) else None
            criterion = bool(epoch is not None and int(epoch) >= 1
                             and outcome != "setup_error" and not werr)
            mrec.update({
                "worker": {"argv": cap["argv"], "rc": cap["rc"], "timeout": cap["timeout"],
                           "result": rq2._trim_obj(worker),
                           "stderr_tail": rq2._tail(cap["stderr"], 600)},
                "flow": {"found": bool(row is not None),
                         "search": "src_ip=%s dst_ip=%s dst_port=8080 src_port=%s, max pkt_count"
                                   % (ATT_IP, VIC_IP, sport),
                         "epoch_id": epoch,
                         "ever_flagged": rq2._row_int(row, "ever_flagged") if row else None,
                         "action_taken": rq2._row_int(row, "action_taken") if row else None,
                         "teardown_rst_sent": rq2._row_int(row, "teardown_rst_sent") if row else None,
                         "row": rq2._trim_obj(row)},
                "outcome": outcome,
                "stats_delta": {"active_teardown_rst_injected": sd.get("active_teardown_rst_injected"),
                                "tier2_drop": sd.get("tier2_drop"),
                                "soft_rl_throttled": sd.get("soft_rl_throttled"),
                                "full": sd},
                "dump_delta": rq2.dump_delta(dump_b_rows, dump_a_rows),
                "criterion_epoch_ge1_no_setup_error_pass": bool(criterion),
                "recorded": True})
            print("phase7d1-align: mimicry %s epoch=%s outcome=%s criterion=%s rst_delta=%s"
                  % (model_key, epoch, outcome, criterion,
                     sd.get("active_teardown_rst_injected")), flush=True)
        except Exception as exc:
            mrec["error"] = "%s: %s" % (type(exc).__name__, exc)
            all_complete = False
        mrec["detach"] = _safe_detach("detach-mimicry-%s" % model_key)
        if "worker" not in mrec:
            all_complete = False
    section["recorded_complete"] = bool(all_complete)
    return section


# ---------------------------------------------------------------- receipts

def _new_receipt():
    return {
        "run": {"script": str(SCRIPT_PATH), "repo": str(REPO),
                "started_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "python": sys.version.splitlines()[0], "platform": sys.platform,
                "feature_names": list(ot.FEATURE_NAMES), "seeds": dict(SEEDS),
                "rule9_disclaimer": RULE9_DISCLAIMER,
                "assumes": "testbed setup already run (og_att/og_mid/og_vic, nginx+upload_sink+c2 up); script never runs setup",
                "reuse": ("experiments/run_phase7c_live_rq2.py + run_phase7c_pcap_rq1.py "
                          "loaded as modules via importlib (main-guarded); see module docstring")},
        "environment": {}, "tools": {}, "capture_models": {}, "capture": {},
        "splits": {}, "golden": {}, "training": {}, "calibration": {"models": {}},
        "models_saved": {}, "offline_eval": {}, "parity": {}, "cross_view": {},
        "check_7d1_1": {}, "check_7d1_2": {}, "check_7d1_3": {}, "check_7d1_4": {},
        "criteria": {}, "cleanup": {}, "errors": {}, "summary": {},
    }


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
    lines = ["OrthoGuard-XDP Phase 7D-1 live alignment summary",
             "receipt: docs/receipts/phase7d1-live-align.json",
             "", "summary:"]
    _flatten(lines, "summary", receipt.get("summary") or {})
    lines.append("")
    lines.append("criteria:")
    _flatten(lines, "criteria", receipt.get("criteria") or {})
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
    for name, ent in sorted(rq2._as_dict(rq2._as_dict(receipt.get("offline_eval")).get("models")).items()):
        m = rq2._as_dict(rq2._as_dict(ent).get("full_denominator"))
        lines.append("  %s fpr=%.4f f1=%.4f recall=%.4f n=%s"
                     % (name, m.get("fpr", 0.0), m.get("f1", 0.0), m.get("recall", 0.0), m.get("n")))
    lines.append("")
    lines.append("check_7d1_1 live benign + bench:")
    c1 = rq2._as_dict(receipt.get("check_7d1_1"))
    for name, ent in sorted(rq2._as_dict(rq2._as_dict(c1.get("live_benign")).get("models")).items()):
        e = rq2._as_dict(ent)
        lines.append("  %s status=%s recorded_complete=%s"
                     % (name, e.get("status"), e.get("recorded_complete")))
        for sg, w in sorted(rq2._as_dict(e.get("benign")).items()):
            dd = rq2._as_dict(rq2._as_dict(w).get("dump_delta"))
            gen = rq2._as_dict(rq2._as_dict(w).get("generator"))
            lines.append("    benign %s completion=%s p95_ms=%s live_fpr_proxy=%s offload=%s"
                         % (sg, gen.get("completion_rate"), gen.get("p95_ms"),
                            dd.get("live_flagged_frac_new"),
                            rq2._as_dict(rq2._as_dict(w).get("live_offload")).get("packet_frac")))
    bench = rq2._as_dict(c1.get("bench"))
    for name in ("og_fast", "og_slow", "vanilla", "noop"):
        b = rq2._as_dict(bench.get(name))
        lines.append("  bench %s seed_row_found=%s tier2_execs_median=%s duration_ns_per_pkt=%s"
                     % (name, b.get("seed_row_found"), b.get("tier2_execs_median"),
                        b.get("duration_ns_per_pkt") or b.get("duration_ns_per_pkt_median")))
    lines.append("")
    lines.append("check_7d1_2 (8443 zero-RST + rescue):")
    c2 = rq2._as_dict(receipt.get("check_7d1_2"))
    s8443 = rq2._as_dict(c2.get("section_8443"))
    lines.append("  8443 rst_delta=%s soft_delta=%s curl200=%s/%s sse_frames=%s"
                 % (s8443.get("rst_delta"), s8443.get("soft_rl_throttled_delta"),
                    s8443.get("curl_rc200_count"), s8443.get("curl_total"),
                    rq2._as_dict(s8443.get("sse")).get("frames_data_lines")))
    for name, ent in sorted(rq2._as_dict(rq2._as_dict(c2.get("rescue")).get("models")).items()):
        for atk, w in sorted(rq2._as_dict(rq2._as_dict(ent).get("attacks")).items()):
            lines.append("  rescue %s %s probe_success=%s rst_delta=%s ss_max=%s"
                         % (name, atk, rq2._as_dict(w).get("probe_success"),
                            rq2._as_dict(w).get("rst_delta"), rq2._as_dict(w).get("ss_max")))
    lines.append("")
    lines.append("check_7d1_3 (EoT head-to-head):")
    c3 = rq2._as_dict(receipt.get("check_7d1_3"))
    for name, ent in sorted(rq2._as_dict(c3.get("models")).items()):
        for budget, w in sorted(rq2._as_dict(rq2._as_dict(ent).get("runs")).items()):
            ww = rq2._as_dict(w)
            lines.append("  eot %s %s probe_success=%s escape_rate=%s live_delivered_or_asr=%s"
                         % (name, budget, ww.get("probe_success"), ww.get("escape_rate"),
                            ww.get("live_delivered_or_asr")))
    lines.append("  compound probe_success=%s unsol_ack=%s syn_stateless=%s flow_creates=%s"
                 % (rq2._as_dict(c3.get("compound")).get("probe_success"),
                    rq2._as_dict(c3.get("compound")).get("unsolicited_ack_filtered_delta"),
                    rq2._as_dict(c3.get("compound")).get("syn_stateless_delta"),
                    rq2._as_dict(c3.get("compound")).get("flow_creates_delta")))
    lines.append("")
    lines.append("check_7d1_4 (mimicry fixed):")
    c4 = rq2._as_dict(receipt.get("check_7d1_4"))
    for name, ent in sorted(rq2._as_dict(c4.get("models")).items()):
        e = rq2._as_dict(ent)
        lines.append("  %s epoch_id=%s outcome=%s criterion_pass=%s"
                     % (name, rq2._as_dict(e.get("flow")).get("epoch_id"), e.get("outcome"),
                        e.get("criterion_epoch_ge1_no_setup_error_pass")))
    lines.append("")
    lines.append(RULE9_DISCLAIMER)
    return "\n".join(lines) + "\n"


def write_receipts(receipt):
    RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rq2._jsonable(receipt), fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_summary(receipt))


def _finalize_summary(receipt, t_start):
    cap = rq2._as_dict(receipt.get("capture"))
    par = rq2._as_dict(receipt.get("parity"))
    clean = rq2._as_dict(receipt.get("cleanup"))
    c1 = rq2._as_dict(receipt.get("check_7d1_1"))
    c2 = rq2._as_dict(receipt.get("check_7d1_2"))
    c3 = rq2._as_dict(receipt.get("check_7d1_3"))
    c4 = rq2._as_dict(receipt.get("check_7d1_4"))
    captures_complete = bool(cap.get("complete"))
    disjoint_pass = bool(rq2._as_dict(cap.get("disjoint")).get("pass"))
    parity_pass = bool(par.get("pass")) and rq2._as_int(par.get("total_mismatches"), -1) == 0
    og_off = rq2._as_dict(rq2._as_dict(rq2._as_dict(receipt.get("offline_eval")).get("models")).get("og_bidir"))
    fpr_val = rq2._as_dict(og_off.get("full_denominator")).get("fpr")
    fpr_pass = bool(fpr_val is not None and float(fpr_val) <= FPR_CRITERION_MAX)
    s8443 = rq2._as_dict(c2.get("section_8443"))
    rst_val = s8443.get("rst_delta")
    rst_pass = bool(rst_val is not None and int(rst_val) == 0)
    soft_val = s8443.get("soft_rl_throttled_delta")
    soft_gt0 = bool(soft_val is not None and int(soft_val) > 0)
    mim_og = rq2._as_dict(rq2._as_dict(c4.get("models")).get("og_bidir"))
    mim_epoch = rq2._as_dict(mim_og.get("flow")).get("epoch_id")
    mim_pass = bool(mim_og.get("criterion_epoch_ge1_no_setup_error_pass"))
    probe_vals = {}
    rescue_models = rq2._as_dict(rq2._as_dict(c2.get("rescue")).get("models"))
    for mk in ("og_nomtd", "og_bidir"):
        for atk, w in sorted(rq2._as_dict(rq2._as_dict(rescue_models.get(mk)).get("attacks")).items()):
            probe_vals["rescue.%s.%s" % (mk, atk)] = rq2._as_dict(w).get("probe_success")
    eot_models = rq2._as_dict(c3.get("models"))
    for budget, w in sorted(rq2._as_dict(rq2._as_dict(eot_models.get("og_bidir")).get("runs")).items()):
        probe_vals["eot.og_bidir.%s" % budget] = rq2._as_dict(w).get("probe_success")
    probe_vals["eot_compound.og_bidir"] = rq2._as_dict(c3.get("compound")).get("probe_success")
    _rescue_vals = {k: v for k, v in probe_vals.items() if k.startswith("rescue.")}
    probe_pass = bool(_rescue_vals) and all(
        (v is not None and float(v) >= PROBE_CRITERION_MIN) for v in _rescue_vals.values())
    live1 = bool(rq2._as_dict(c1.get("live_benign")).get("recorded_complete")
                 and rq2._as_dict(c1.get("bench")).get("recorded_complete"))
    live2 = bool(s8443.get("recorded_complete")
                 and rq2._as_dict(c2.get("rescue")).get("recorded_complete"))
    live3 = bool(c3.get("recorded_complete"))
    live4 = bool(c4.get("recorded_complete"))
    live_recorded = bool(live1 and live2 and live3 and live4)
    pins_gone = bool(rq2._as_dict(clean.get("verify")).get("pins_gone"))
    receipt["criteria"] = {
        "offline_og_bidir_fpr_le_0p05": {"value": fpr_val, "threshold": FPR_CRITERION_MAX,
                                         "pass": bool(fpr_pass)},
        "check_7d1_2_rst_eq_0": {"value": rst_val, "pass": bool(rst_pass)},
        "check_7d1_2_soft_gt0_recorded": {"value": soft_val, "pass": bool(soft_gt0),
                                           "in_exit_gate": False,
                                           "note": ("recorded measurement per brief section C; "
                                                    "not in the section-F exit gate list")},
        "check_7d1_4_mimicry_og_bidir_epoch_ge1_no_setup_error": {
            "value": mim_epoch, "pass": bool(mim_pass)},
        "probe_ge_0p8_defended_og_models": {
            "threshold": PROBE_CRITERION_MIN, "pass": bool(probe_pass),
            "scope": ("OG-NoMTD + OG-Bidir RESCUE probes (slowloris+rudy) only "
                      "(spec 7D1-2 gate); EoT/compound probe_success values are "
                      "recorded diagnostics, not gates; Vanilla/AdvTrain values "
                      "are recorded comparison data"),
            "values": probe_vals},
        "live_sections_recorded": {"check_7d1_1": bool(live1), "check_7d1_2": bool(live2),
                                   "check_7d1_3": bool(live3), "check_7d1_4": bool(live4),
                                   "pass": bool(live_recorded)},
    }
    ok = bool(captures_complete and disjoint_pass and parity_pass and rst_pass
              and mim_pass and fpr_pass and probe_pass and live_recorded)
    receipt["summary"] = {
        "status": "complete" if ok else "incomplete",
        "captures_complete": captures_complete,
        "disjoint_pass": disjoint_pass,
        "parity_pass": parity_pass,
        "parity_total_mismatches": par.get("total_mismatches"),
        "fpr_criterion_pass": bool(fpr_pass),
        "fpr_og_bidir_full_denominator": fpr_val,
        "rst_zero_criterion_pass": bool(rst_pass),
        "mimicry_og_bidir_criterion_pass": bool(mim_pass),
        "probe_criterion_pass": bool(probe_pass),
        "live_recorded_complete": bool(live_recorded),
        "live_sections": {"check_7d1_1": bool(live1), "check_7d1_2": bool(live2),
                          "check_7d1_3": bool(live3), "check_7d1_4": bool(live4)},
        "pins_gone_after_detach": pins_gone,
        "exit_code_basis": ("exit 0 iff captures complete AND disjoint pass AND parity "
                            "0 mismatches AND 7D1-2 rst==0 AND 7D1-4 OG-Bidir epoch>=1 "
                            "(no setup_error) AND offline og_bidir FPR<=0.05 AND "
                            "defended-OG probe>=0.8 (scope in criteria) AND live "
                            "sections recorded; soft_rl_throttled>0 is recorded "
                            "only (in_exit_gate=false)"),
        "runtime_s": round(time.monotonic() - t_start, 3),
        "rule9_disclaimer": RULE9_DISCLAIMER,
    }
    return 0 if ok else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--mimicry-worker-fixed":
        return _mimicry_worker_fixed(argv[1:])
    t_start = time.monotonic()
    receipt = _new_receipt()
    collected = {}
    ctx = None
    splits = {}
    _pending_rc = [1]
    try:
        receipt["environment"] = {
            "netns_list": rq2._cap_rec(rq2.run_capture(["ip", "netns", "list"], timeout=15,
                                                       log_tag="env-netns")),
            "loader_exists": bool(LOADER.is_file()),
            "tier1_obj_exists": bool(T1_OBJ.is_file()),
            "tier2_obj_exists": bool(T2_OBJ.is_file()),
            "egress_obj_exists": bool(EG_OBJ.is_file()),
            "vanilla_obj_exists": bool(VANILLA_OBJ.is_file()),
            "noop_obj_exists": bool(NOOP_OBJ.is_file()),
            "og_eval_exists": bool(rq2._resolve_binary("c_og_eval").is_file()),
            "tree_eval_exists": bool(rq2._resolve_binary("c_tree_eval").is_file()),
        }
        receipt["tools"] = {
            "curl": rq2._tool_first_line("curl", ["--version"]),
            "ss": rq2._tool_first_line("ss", ["-h"]),
            "slowhttptest": rq2._tool_first_line("slowhttptest", ["-h"]),
            "ab": rq2._tool_first_line("ab", ["-h"]),
            "hping3_path": shutil.which("hping3"),
            "tc_path": shutil.which("tc"),
        }
        receipt["capture_models"] = rq2._find_capture_models()
        captures_complete, splits = run_captures_7d1(receipt, collected)
        receipt["splits"] = {s: {k: v for k, v in splits[s].items()
                                 if k not in ("X", "y", "expert_ids", "families",
                                              "subgroups", "flow_keys", "window_ids")}
                             for s in splits}
        if captures_complete and splits:
            ctx = train_models_7d1(splits)
            receipt["training"] = ctx["training_rec"]
            receipt["calibration"] = ctx["calibration"]
            receipt["models_saved"] = {"dir": str(MODEL_DIR), "files": ctx["models_saved"],
                                       "calibration_path": ctx["calibration_path"]}
            offline_rec, _preds = rq2.offline_eval(ctx, splits)
            receipt["offline_eval"] = offline_rec
            receipt["parity"] = rq2.parity_checks(ctx, splits)
            receipt["cross_view"] = rq2.cross_view(ctx, splits)
            live_benign = _check_live_benign(ctx, offline_rec)
            bench = _bench_section(ctx, splits)
            receipt["check_7d1_1"] = {
                "offline_eval_ref": ("see offline_eval section (full-denominator, shared "
                                     "min_pkts gated); og_bidir FPR<=0.05 criterion recorded "
                                     "in criteria block"),
                "fpr_criterion": {"model": "og_bidir",
                                  "fpr_full_denominator": rq2._as_dict(
                                      rq2._as_dict(rq2._as_dict(
                                          offline_rec.get("models")).get("og_bidir")).get(
                                      "full_denominator")).get("fpr"),
                                  "threshold": FPR_CRITERION_MAX},
                "live_benign": live_benign,
                "bench": bench,
                "recorded_complete": bool(live_benign.get("recorded_complete")
                                          and bench.get("recorded_complete"))}
            s8443 = _check_8443(ctx)
            rescue = _check_rescue(ctx)
            receipt["check_7d1_2"] = {
                "section_8443": s8443, "rescue": rescue,
                "recorded_complete": bool(s8443.get("recorded_complete")
                                          and rescue.get("recorded_complete"))}
            receipt["check_7d1_3"] = _check_eot(ctx)
            receipt["check_7d1_4"] = _check_mimicry(ctx)
        else:
            receipt["errors"]["pipeline"] = ("captures incomplete/blocked; "
                                             "training+live skipped (see capture section)")
    except Exception as exc:
        receipt["errors"]["top_error"] = "%s: %s" % (type(exc).__name__, exc)
        print("phase7d1-align: TOP ERROR %s: %s" % (type(exc).__name__, exc), flush=True)
    finally:
        try:
            rq2.cleanup_all_bg()
        except Exception as exc:
            receipt["errors"]["cleanup_bg"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            receipt["cleanup"] = {"detach": _safe_detach("detach-final")}
        except Exception as exc:
            receipt["cleanup"] = {"detach_error": "%s: %s" % (type(exc).__name__, exc)}
        try:
            receipt["cleanup"]["verify"] = rq2.verify_pins_gone()
        except Exception as exc:
            receipt["cleanup"]["verify_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            _pending_rc[0] = _finalize_summary(receipt, t_start)
        except Exception as exc:
            receipt["errors"]["finalize_error"] = "%s: %s" % (type(exc).__name__, exc)
            _pending_rc[0] = 1
    try:
        write_receipts(receipt)
    except Exception as exc:
        print("phase7d1-align: RECEIPT WRITE FAILED %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
        return 1
    print("phase7d1-align: status=%s rc=%d receipts=%s"
          % (receipt["summary"].get("status"), _pending_rc[0], RECEIPT_JSON), flush=True)
    return _pending_rc[0]


if __name__ == "__main__":
    raise SystemExit(main())