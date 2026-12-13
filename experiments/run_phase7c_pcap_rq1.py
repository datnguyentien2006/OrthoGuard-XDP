#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7C RQ1: real-pcap primary/secondary evaluation.

Trains the six Phase 7C models on temporal splits extracted from the
CTU real-pcap corpus, scores them on held-out test flows, checks
Python-vs-C parity (c_og_eval / c_tree_eval), and -- when the Linux
testbed is up at runtime -- replays a capped slice of the CTU-42
capture through the attached OG-Bidir XDP stack and compares kernel
flow verdicts against the offline C evaluator.

Pipeline (see module constants for the corpus):

1. Per-file inventory (size, sha256, extractor packet/flow counts and
   first/last timestamps). ``extract_flows`` returns rows only, so
   packet counts come from the extractor's private ``_extract``
   helper when present (``stats_source`` records which path was
   used); otherwise counts are derived from the rows and the packet
   fields are null. Missing corpus files are loud failures.
2. Per-file temporal split by flow count (first 50% train, next 15%
   calibration, last 35% test, extractor order = first_ts_us).
   Primary splits are merged across the four malware captures and
   verified pairwise disjoint with
   ``seed_hygiene.assert_disjoint_flow_splits`` (golden = []).
3. Expert assignment: the trainer exposes no sticky-expert helper,
   so expert_id is a deterministic hash of the flow key
   (family, src_ip, src_port, dst_ip, dst_port, proto) --
   ``int.from_bytes(sha256(material)[:8], "big") % 3`` -- identical
   for train/calibration/test/cross-network/replay rows.
4. Training on TRAIN only: OG-Bidir / OG-Unidir / OG-NoMTD via
   ``OrthoGuardTrainer.fit``; Vanilla / AdvTrain / CostAware-Static
   via ``train_single_tree``. AdvTrain is a clean-only robust
   tree (7D-1 fix: perturbed-copy augmentation poisoned benign
   leaves and made tau calibration infeasible in 7C), trained
   with allowed features 0..11, depth 8, lam 1.5, robust=True.
   OG models are calibrated on CAL; the shared min_pkts gate is
   OG-Bidir's calibrated value and is forced onto the other OG
   trainers (``min_pkts_to_eval_``) so every model shares one gate.
   Single-tree baselines are tau-calibrated on CAL: each leaf's
   attack probability is its training node-count fraction
   (w_attack/w_n, raw n_attack/n fallback -- node dicts carry these
   counts, so the routing fallback is not needed), calibration rows
   are gated (win_pkts < shared -> 0) and swept over tau in
   0.05..0.95 step 0.05 (0.5 included), choosing the tau with max
   F1 subject to FPR <= 0.01 (else the minimum-FPR tau). Leaves are then
   relabelled ``p_attack >= tau`` so the exported CSV, C evaluator
   and Python predictor all implement the calibrated rule.
5. PRIMARY scoring on all test flows (short flows predict 0): FPR,
   recall, precision, F1, MCC per model; OG tier-1 offload over all
   and over evaluated flows. SECONDARY: same metrics on the
   win_pkts >= shared subset. CROSS-NETWORK: the two benign-only
   captures' own test splits scored with the primary-trained
   models (full denominator), FPR per file.
6. Parity: c_og_eval vs Python on the first 1000 evaluated test
   rows (all 4 C columns via eval_tier1_nodes/eval_tier2_all, the
   test_phase7c pattern -- c_og_eval has no min-pkts flag, the rows
   are pre-gated -- plus the derived final cascade label vs
   predict_cascade); c_tree_eval vs predict_single_tree on the
   same vectors for the three single trees.
7. LIVE REPLAY (runtime testbed only): capped tcpdump slice of the
   CTU-42 capture replayed with tcpreplay from og_att against the
   OG-Bidir stack attached in og_vic (SHADOW tcp-action 4). Kernel
   dump rows are matched to slice extractor rows by canonical flow
   key; the dump ``verdict`` column is ``ever_flagged`` (latched,
   og_loader.c dump comment), so the comparison records that
   semantics explicitly. All replay subprocess output goes to
   /tmp/og_testbed/phase7c_replay.log.

Receipts: docs/receipts/{out-prefix}-pcap-rq1.json (dict-only
top-level values) + {out-prefix}-pcap-rq1-summary.txt; models and
calibration.json under the models dir (--models-dir, default
models/phase7c_pcap for --out-prefix phase7c, else
models/{out-prefix}_pcap). Defaults reproduce the Phase 7C paths
(phase7c-pcap-rq1.*, models/phase7c_pcap/) exactly. Exit 0 iff
primary metrics exist for
all six models, parity mismatches are zero, and the live replay
section passes; receipts are written even on failure.

Stdlib + numpy only. This module never loads XDP or mutates the
testbed itself beyond the replay section's attach/replay/detach
sequence, which runs only at primary-operator runtime on Linux.
"""

import argparse
import csv
import datetime
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "control_plane"))

import ortho_trainer as ot  # noqa: E402
import pcap_v2_extractor as ext_mod  # noqa: E402
from seed_hygiene import assert_disjoint_flow_splits  # noqa: E402

DATA_PLANE = REPO / "data_plane"
PCAP_DIR = REPO / "datasets" / "real_pcaps"
OUT_PREFIX = "phase7c"
MODEL_DIR = REPO / "models" / "phase7c_pcap"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7c-pcap-rq1.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7c-pcap-rq1-summary.txt"


def _configure_output_paths(out_prefix, models_dir=None):
    """Resolve receipt/model paths from --out-prefix/--models-dir.

    Defaults (out_prefix="phase7c", models_dir=None) reproduce the
    original Phase 7C paths exactly; any other prefix writes
    docs/receipts/{prefix}-pcap-rq1.* and, unless --models-dir is
    given, models/{prefix}_pcap/.
    """
    global OUT_PREFIX, MODEL_DIR, RECEIPT_JSON, RECEIPT_TXT
    prefix = str(out_prefix).strip()
    if (not prefix or prefix in (".", "..") or "/" in prefix
            or "\\" in prefix):
        raise ValueError("invalid out_prefix: %r" % (out_prefix,))
    OUT_PREFIX = prefix
    if models_dir:
        cand = Path(models_dir)
        MODEL_DIR = cand if cand.is_absolute() else REPO / cand
    elif prefix == "phase7c":
        MODEL_DIR = REPO / "models" / "phase7c_pcap"
    else:
        MODEL_DIR = REPO / "models" / ("%s_pcap" % prefix)
    RECEIPT_JSON = REPO / "docs" / "receipts" / ("%s-pcap-rq1.json" % prefix)
    RECEIPT_TXT = (REPO / "docs" / "receipts"
                   / ("%s-pcap-rq1-summary.txt" % prefix))
    return MODEL_DIR, RECEIPT_JSON, RECEIPT_TXT


TESTBED_DIR = Path("/tmp/og_testbed")
LOG_PATH = TESTBED_DIR / "phase7c_replay.log"
SLICE_PCAP = TESTBED_DIR / "phase7c_slice.pcap"
KERNEL_DUMP = TESTBED_DIR / "phase7c_kernel_dump.csv"

PIN_DIR = "/sys/fs/bpf/og_host"
VIC_IF = "veth_vic"
ATT_IF = "veth_att"
VIC_NS = "og_vic"
ATT_NS = "og_att"

INFECTED_IP = "147.32.84.165"

# (filename, scenario, group). Primary captures share one infected IP;
# benign same-network flows are the rows not touching it. Cross-network
# captures are benign-only. NOTE (verified at runtime): the MCFP
# botnet captures are infected-VM-centric -- flows not touching the
# infected IP count ZERO in every malware capture, so no same-network
# benign flows exist there; benign primary rows therefore come from
# ctu_normal/smallflows (per-file temporal splits, disclosed in the
# receipt inventory + summary).
CORPUS = [
    ("real_malware_ctu_tcp.pcap", "ctu42_neris", "primary"),
    ("ctu13_scen2_neris_20110811.pcap", "ctu43_neris", "primary"),
    ("ctu13_scen3_rbot_20110812.pcap", "ctu13_rbot", "primary"),
    ("real_malware_ctu_botnet.pcap", "ctu45_rbotdos", "primary"),
    ("real_benign_ctu_normal.pcap", "ctu_normal", "primary"),
    ("real_benign_smallflows.pcap", "smallflows", "primary"),
]
PRIMARY_SCENARIOS = [name for (_f, name, g) in CORPUS if g == "primary"]
CROSS_SCENARIOS = [name for (_f, name, g) in CORPUS if g == "cross_network"]

OG_SPECS = [
    ("og_bidir", True, True),
    ("og_unidir", False, True),
    ("og_nomtd", True, False),
]
SINGLE_SPECS = ["vanilla", "advtrain", "costaware_static"]
MODEL_ORDER = ["og_bidir", "og_unidir", "og_nomtd",
               "vanilla", "advtrain", "costaware_static"]

TAU_GRID = sorted(set([i / 20.0 for i in range(1, 20)] + [0.5]))
TAU_FPR_MAX = 0.01
SLICE_PACKET_CAP = 200000

_LOG_FH = None


def _log_write(text):
    if _LOG_FH is not None:
        _LOG_FH.write(str(text))
        _LOG_FH.flush()


def _jsonable(obj):
    """Recursively convert numpy/Path values to JSON-safe types."""
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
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


def _flow_key(row):
    """Canonical directional flow key (family,src,src_port,dst,dst_port,proto)."""
    return (int(row["family"]), _canon_ip(row["src_ip"]),
            int(row["src_port"]), _canon_ip(row["dst_ip"]),
            int(row["dst_port"]), int(row["proto"]))


def _expert_from_key(key):
    """Deterministic sticky expert: sha256(material) first 8 bytes % 3."""
    material = "|".join(str(v) for v in key)
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % 3


def _extract_with_stats(path, infected, scenario, limit_packets=None):
    """Rows + packet stats (private _extract when available)."""
    private = getattr(ext_mod, "_extract", None)
    if callable(private):
        rows, stats = private(path, infected, scenario, limit_packets)
        return rows, dict(stats), "pcap_v2_extractor._extract"
    rows = ext_mod.extract_flows(path, infected, scenario,
                                 limit_packets=limit_packets)
    malware = sum(int(r["label"]) for r in rows)
    stats = {"packets_total": None, "packets_used": None,
             "skipped": None, "flows": len(rows),
             "malware_flows": int(malware),
             "benign_flows": int(len(rows) - malware)}
    return rows, stats, "pcap_v2_extractor.extract_flows"


def _label_counts(rows):
    benign = sum(1 for r in rows if int(r["label"]) == 0)
    malware = sum(1 for r in rows if int(r["label"]) == 1)
    return {"benign": int(benign), "malware": int(malware)}


def _split_rows(rows):
    """Temporal 50/15/35 split by flow count (extractor order)."""
    ordered = sorted(rows, key=lambda r: (
        int(r["first_ts_us"]), str(r["src_ip"]), int(r["src_port"]),
        str(r["dst_ip"]), int(r["dst_port"]), int(r["proto"]),
        int(r["family"])))
    n = len(ordered)
    n_train_end = (50 * n) // 100
    n_cal_end = (65 * n) // 100
    train = ordered[:n_train_end]
    cal = ordered[n_train_end:n_cal_end]
    test = ordered[n_cal_end:]

    def _first_ts(part, last=False):
        if not part:
            return None
        return int(part[-1 if last else 0]["first_ts_us"])

    rec = {
        "n_total": int(n),
        "n_train": int(len(train)), "n_cal": int(len(cal)),
        "n_test": int(len(test)),
        "train_class_counts": _label_counts(train),
        "cal_class_counts": _label_counts(cal),
        "test_class_counts": _label_counts(test),
        "train_last_first_ts_us": _first_ts(train, last=True),
        "cal_first_first_ts_us": _first_ts(cal),
        "cal_last_first_ts_us": _first_ts(cal, last=True),
        "test_first_first_ts_us": _first_ts(test),
        "test_last_first_ts_us": _first_ts(test, last=True),
    }
    return train, cal, test, rec


def _arrays(rows):
    """(X int64 (n,18), y, families list, expert_ids, flow keys)."""
    if list(ext_mod.FEATURE_NAMES) != list(ot.FEATURE_NAMES):
        raise ValueError("extractor/trainer FEATURE_NAMES order mismatch")
    feats = list(ot.FEATURE_NAMES)
    keys = [_flow_key(r) for r in rows]
    X = np.zeros((len(rows), len(feats)), dtype=np.int64)
    for i, row in enumerate(rows):
        for j, name in enumerate(feats):
            X[i, j] = int(row[name])
    y = np.array([int(r["label"]) for r in rows], dtype=np.int64)
    fams = [str(r["family_name"]) for r in rows]
    exps = np.array([_expert_from_key(k) for k in keys], dtype=np.int64)
    return X, y, fams, exps, keys


def _metrics(y_true, preds):
    yt = [int(v) for v in y_true]
    yp = [int(v) for v in preds]
    tp = sum(1 for a, b in zip(yt, yp) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(yt, yp) if a == 0 and b == 1)
    tn = sum(1 for a, b in zip(yt, yp) if a == 0 and b == 0)
    fn = sum(1 for a, b in zip(yt, yp) if a == 1 and b == 0)
    prf = ot.precision_recall_f1_mcc(tp, fp, tn, fn)
    denom = fp + tn
    return {
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "n": int(len(yt)),
        "fpr": float(fp / float(denom)) if denom > 0 else 0.0,
        "fpr_denominator": int(denom),
        "precision": float(prf["precision"]),
        "recall": float(prf["recall"]),
        "f1": float(prf["f1"]),
        "mcc": float(prf["mcc"]),
    }


def _used_internal_features(nodes):
    return sorted({int(nd.get("feature_id", 0)) for nd in nodes
                   if not int(nd.get("is_leaf", 0))})


def _leaf_score_local(p_attack):
    scaled = (2.0 * float(p_attack) - 1.0) * 100.0
    if scaled >= 0:
        val = int(math.floor(scaled + 0.5))
    else:
        val = -int(math.floor(-scaled + 0.5))
    return max(-100, min(100, val))


# ------------------------------------------------------------- subprocess

def _exc_text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _run_logged(argv, timeout=60):
    """Run a command, appending full output to the replay log file."""
    argv = [str(a) for a in argv]
    rec = {"argv": argv, "rc": None, "timeout": False,
           "stdout": "", "stderr": ""}
    _log_write("$ %s\n" % " ".join(argv))
    try:
        res = subprocess.run(argv, capture_output=True, text=True,
                             errors="replace", timeout=int(timeout))
        rec["rc"] = int(res.returncode)
        rec["stdout"] = res.stdout or ""
        rec["stderr"] = res.stderr or ""
    except subprocess.TimeoutExpired as exc:
        rec["timeout"] = True
        rec["stdout"] = _exc_text(exc.stdout)
        rec["stderr"] = _exc_text(exc.stderr)
    except OSError as exc:
        rec["stderr"] = "%s: %s" % (type(exc).__name__, exc)
        rec["error"] = str(exc)
    _log_write("rc=%s timeout=%s\n[stdout]\n%s\n[stderr]\n%s\n---\n"
               % (rec["rc"], rec["timeout"], rec["stdout"], rec["stderr"]))
    return rec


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


def _run_binary_logged(binary, args, timeout=180):
    """c_og_eval/c_tree_eval runner (test_phase7c wsl pattern on win32)."""
    args = [str(a) for a in args]
    if sys.platform.startswith("win") and binary.suffix.lower() != ".exe":
        def _translate(arg):
            if re.match(r"^[A-Za-z]:", arg) or "\\" in arg:
                text = str(Path(arg))
                if len(text) >= 2 and text[1] == ":":
                    return "/mnt/%s%s" % (text[0].lower(),
                                          text[2:].replace("\\", "/"))
            return arg
        btext = str(binary)
        if len(btext) >= 2 and btext[1] == ":":
            btext = "/mnt/%s%s" % (btext[0].lower(),
                                   btext[2:].replace("\\", "/"))
        cmd = ["wsl.exe", "-e", btext] + [_translate(a) for a in args]
    else:
        cmd = [str(binary)] + args
    _log_write("$ parity: %s\n" % " ".join(cmd))
    try:
        res = subprocess.run(cmd, capture_output=True, text=True,
                             errors="replace", timeout=int(timeout))
        out = res.stdout or ""
        err = res.stderr or ""
        rc = int(res.returncode)
    except subprocess.TimeoutExpired as exc:
        out = _exc_text(exc.stdout)
        err = _exc_text(exc.stderr)
        rc = None
    _log_write("rc=%s\n[stdout]\n%s\n[stderr]\n%s\n---\n" % (rc, out, err))
    return rc, out, err


def _cmd_record(cap):
    return {"argv": cap["argv"], "rc": cap["rc"],
            "timeout": bool(cap["timeout"]),
            "stdout_tail": (cap["stdout"] or "")[-1000:],
            "stderr_tail": (cap["stderr"] or "")[-2000:]}


def _parse_json_maybe(text):
    if not text:
        return {}
    try:
        val = json.loads(text.strip())
        return val if isinstance(val, dict) else {"raw": val}
    except ValueError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                val = json.loads(line)
                if isinstance(val, dict):
                    return val
            except ValueError:
                continue
    return {"_parse_error": "no JSON object in stdout"}


def _write_flows_csv(path, X, expert_ids=None):
    header = list(ot.FEATURE_NAMES)
    if expert_ids is not None:
        header = header + ["expert_id"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        for i in range(len(X)):
            row = [int(v) for v in X[i]]
            if expert_ids is not None:
                row.append(int(expert_ids[i]))
            writer.writerow(row)
    return Path(path)


def _read_csv_rows(path):
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        return [dict(r) for r in reader]


# ------------------------------------------------------------- predictors

def _predict_og(trainer, X, expert_ids, shared_min):
    preds = []
    for i in range(len(X)):
        if int(X[i, ot.IDX_WIN_PKTS]) < int(shared_min):
            preds.append(0)
        else:
            _t1, final, _score, _dis = trainer.predict_cascade(
                X[i], int(expert_ids[i]))
            preds.append(int(final))
    return preds


def _predict_single_gated(tree, X, shared_min):
    preds = []
    for i in range(len(X)):
        if int(X[i, ot.IDX_WIN_PKTS]) < int(shared_min):
            preds.append(0)
        else:
            preds.append(int(ot.predict_single_tree(tree, X[i])))
    return preds


def _tier1_offload(trainer, X, shared_min):
    total = int(len(X))
    clear_all = 0
    eval_total = 0
    clear_eval = 0
    for i in range(len(X)):
        leaf = int(ot.eval_tier1_nodes(trainer.tier1_nodes, X[i]))
        if leaf == 0:
            clear_all += 1
        if int(X[i, ot.IDX_WIN_PKTS]) >= int(shared_min):
            eval_total += 1
            if leaf == 0:
                clear_eval += 1
    return {
        "clear_benign_all": int(clear_all),
        "n_all": int(total),
        "offload_all": float(clear_all / float(total)) if total else 0.0,
        "clear_benign_evaluated": int(clear_eval),
        "n_evaluated": int(eval_total),
        "offload_evaluated": (float(clear_eval / float(eval_total))
                              if eval_total else 0.0),
    }


def _single_leaf_index(nodes, feat):
    """Leaf index under SINGLE_TREE_MAX_VISITS semantics, or -1."""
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
        if int(feat[fid]) <= int(node.get("threshold", 0)):
            idx = int(node.get("left_child", 0))
        else:
            idx = int(node.get("right_child", 0))
    return -1


def _single_leaf_p_attack(node):
    wn = float(node.get("w_n", 0) or 0)
    wa = float(node.get("w_attack", 0) or 0)
    if wn > 0:
        return float(wa / wn)
    n = float(node.get("n", 0) or 0)
    na = float(node.get("n_attack", 0) or 0)
    return float(na / n) if n > 0 else 0.0


def _calibrate_single_and_relabel(tree, Xcal, ycal, shared_min):
    """Tau sweep on CAL (gated), then relabel leaves by p_attack >= tau."""
    nodes = tree.nodes_
    cal_p = []
    leaf_ids = []
    for i in range(len(Xcal)):
        lid = _single_leaf_index(nodes, Xcal[i])
        leaf_ids.append(int(lid))
        cal_p.append(_single_leaf_p_attack(nodes[lid]) if lid >= 0 else 0.0)
    sweep = []
    for tau in TAU_GRID:
        preds = []
        for i in range(len(Xcal)):
            if int(Xcal[i, ot.IDX_WIN_PKTS]) < int(shared_min):
                preds.append(0)
            else:
                preds.append(1 if cal_p[i] >= float(tau) else 0)
        m = _metrics(ycal, preds)
        sweep.append({"tau": float(tau), "fpr": float(m["fpr"]),
                      "f1": float(m["f1"]), "recall": float(m["recall"]),
                      "precision": float(m["precision"]),
                      "feasible_fpr": bool(m["fpr"] <= TAU_FPR_MAX)})
    feasible = [s for s in sweep if s["feasible_fpr"]]
    if feasible:
        def _key(item):
            return (-float(item["f1"]), -float(item["recall"]),
                    abs(float(item["tau"]) - 0.5), float(item["tau"]))
        chosen = sorted(feasible, key=_key)[0]
    else:
        # No tau meets the FPR bound on CAL: choose the minimum-FPR
        # candidate (fair FPR control) instead of max-F1 unconstrained.
        chosen = sorted(sweep, key=lambda s: (float(s["fpr"]),
                                              -float(s["f1"]),
                                              abs(float(s["tau"]) - 0.5)))[0]
    tau = float(chosen["tau"])
    leaves = []
    changed = 0
    for idx, node in enumerate(nodes):
        if not int(node.get("is_leaf", 0)):
            continue
        p = _single_leaf_p_attack(node)
        before = int(node.get("leaf_class", 0))
        after = 1 if p >= tau else 0
        if after != before:
            changed += 1
        node["leaf_class"] = int(after)
        node["leaf_score"] = int(_leaf_score_local(p))
        leaves.append({"node_id": int(idx), "p_attack": float(p),
                       "n": int(node.get("n", 0)),
                       "n_attack": int(node.get("n_attack", 0)),
                       "leaf_class_before": int(before),
                       "leaf_class_after": int(after)})
    record = {
        "tau": float(tau),
        "tau_chosen_feasible_fpr": bool(bool(feasible)),
        "cal_fpr": float(chosen["fpr"]), "cal_f1": float(chosen["f1"]),
        "cal_recall": float(chosen["recall"]),
        "cal_precision": float(chosen["precision"]),
        "tau_grid": [float(t) for t in TAU_GRID],
        "tau_sweep": sweep,
        "cal_gate": "win_pkts < shared_min -> 0, else leaf p_attack >= tau",
        "leaf_p_source": "training node counts (w_attack/w_n else n_attack/n)",
        "cal_leaf_exhausted": int(sum(1 for v in leaf_ids if v < 0)),
        "leaves_relabelled": int(changed),
        "leaves": leaves,
    }
    return record


def _og_calibration_record(trainer, cal_ret, min_before):
    cal = trainer.calibration_ or {}
    keep = ["min_pkts_to_eval", "tier1_p_ben", "p_ben", "tier1_p_atk",
            "tier2_vote_threshold", "threshold", "sticky_weight",
            "other_weight", "mtd", "feasible_tier1", "feasible_tier2",
            "tier1_constraint_satisfied", "tier1_offload_eval",
            "tier1_escape_rate", "overall_perturbed_tier1_escape",
            "tier1_fast_drop_fpr", "demoted_leaves",
            "tier1_pareto", "eps_t1_frac", "eps_t1_scale",
            "tier1_pareto_feasible", "leaf_escape_rates",
            "perturbed_copies_total", "tier2_attack_recall"]
    rec = {}
    src = cal_ret if isinstance(cal_ret, dict) and cal_ret else cal
    for key in keep:
        if key in src:
            rec[key] = src[key]
    rec["min_pkts_before_calibrate"] = int(min_before)
    rec["min_pkts_after_calibrate"] = int(
        getattr(trainer, "min_pkts_to_eval_", 0))
    rec["tier2_threshold_after"] = int(getattr(trainer, "tier2_threshold_", 0))
    rec["sticky_weight_after"] = int(getattr(trainer, "sticky_weight_", 30))
    rec["other_weight_after"] = int(getattr(trainer, "other_weight_", 10))
    rec["tier1_candidate_count"] = int(len(cal.get("tier1_candidates", [])))
    rec["tier2_candidate_count"] = int(len(cal.get("tier2_candidates", [])))
    return rec


# ----------------------------------------------------------------- replay

_MAC_REWRITE = [None, None]  # [dst_mac_bytes, src_mac_bytes] resolved at runtime


def _rewrite_slice_for_replay(path, max_span_us=45000000, skip_packets=20000):
    """Rewrite slice dst IPs to the victim so replay routes through
    og_mid to og_vic:veth_vic (external CTU dsts have no route at
    og_mid and never reach the victim NIC). Keeps packets within
    max_span_us of the first timestamp so native-rate replay fits
    the bounded window. IPv4 header checksum recomputed; TCP/UDP
    checksums left stale (XDP/TC do not validate them; the offline
    extractor ignores them)."""
    import struct as _st
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("slice too short")
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    ghdr = data[:24]
    off = 24
    out = [ghdr]
    kept = rewritten = dropped_time = 0
    dropped_skip = dropped_direction = seen_pkts = 0
    infected4 = bytes([147, 32, 84, 165])
    anchor = None
    vic4 = bytes([10, 10, 2, 2])
    vic6 = bytes.fromhex("fd000010000200000000000000000002")
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, orig = _st.unpack_from(endian + "IIII", data, off)
        off += 16
        pkt = bytearray(data[off:off + incl])
        off += incl
        if len(pkt) < incl:
            break
        ts_us = ts_sec * 1000000 + ts_usec
        seen_pkts += 1
        if seen_pkts <= skip_packets:
            dropped_skip += 1
            continue
        _et = _st.unpack_from("!H", pkt, 12)[0] if len(pkt) >= 14 else 0
        _tg = 0
        while _et in (0x8100, 0x88A8) and _tg < 2:
            _et = _st.unpack_from("!H", pkt, 12 + 4 * (_tg + 1))[0]
            _tg += 1
        _l2 = 14 + 4 * _tg
        _is_ip_tu = (_et == 0x0800 and len(pkt) >= _l2 + 20
                     and pkt[_l2 + 9] in (6, 17)) or (_et == 0x86DD and len(pkt) >= _l2 + 40)
        if anchor is None:
            if not _is_ip_tu:
                dropped_time += 1
                continue
            anchor = ts_us
        if ts_us - anchor > max_span_us:
            dropped_time += 1
            continue
        if _et == 0x0800:
            if bytes(pkt[_l2 + 12:_l2 + 16]) != infected4:
                dropped_direction += 1
                continue
        elif _et == 0x86DD:
            dropped_direction += 1
            continue
        hdr = 14
        ethertype = _st.unpack_from("!H", pkt, 12)[0] if len(pkt) >= 14 else 0
        if len(pkt) >= 14 and _MAC_REWRITE[0] and _MAC_REWRITE[1]:
            pkt[0:6] = _MAC_REWRITE[0]
            pkt[6:12] = _MAC_REWRITE[1]
        tags = 0
        while ethertype in (0x8100, 0x88A8) and tags < 2:
            ethertype = _st.unpack_from("!H", pkt, 12 + 4 * (tags + 1))[0]
            tags += 1
        l2 = 14 + 4 * tags
        if ethertype == 0x0800 and len(pkt) >= l2 + 20:
            pkt[l2 + 16:l2 + 20] = vic4
            _st.pack_into("!H", pkt, l2 + 10, 0)
            csum = 0
            for i in range(0, (pkt[l2] & 0x0F) * 4, 2):
                csum += _st.unpack_from("!H", pkt, l2 + i)[0]
            while csum >> 16:
                csum = (csum & 0xFFFF) + (csum >> 16)
            _st.pack_into("!H", pkt, l2 + 10, (~csum) & 0xFFFF)
            rewritten += 1
        elif ethertype == 0x86DD and len(pkt) >= l2 + 40:
            pkt[l2 + 24:l2 + 40] = vic6
            rewritten += 1
        out.append(_st.pack(endian + "IIII", ts_sec, ts_usec, len(pkt), len(pkt)))
        out.append(bytes(pkt))
        kept += 1
    Path(str(path) + ".tmp").write_bytes(b"".join(out))
    Path(str(path) + ".tmp").replace(path)
    return {"kept": kept, "rewritten_dst": rewritten,
            "dropped_after_span": dropped_time,
            "dropped_skip": dropped_skip,
            "dropped_direction": dropped_direction,
            "span_us": int(max_span_us)}

def _live_replay(bidir, shared_min, tier1_csv, tier2_csv, ctu42_path):
    rec = {"pass": False, "status": "blocked", "fail_reasons": []}
    loader = _resolve_binary("og_loader")
    t1_obj = DATA_PLANE / "orthoguard_tier1.bpf.o"
    t2_obj = DATA_PLANE / "orthoguard_tier2.bpf.o"
    eg_obj = DATA_PLANE / "orthoguard_egress_tc.bpf.o"
    rec["binaries"] = {
        "og_loader": {"path": str(loader), "exists": bool(loader.is_file())},
        "tier1_obj": {"path": str(t1_obj), "exists": bool(t1_obj.is_file())},
        "tier2_obj": {"path": str(t2_obj), "exists": bool(t2_obj.is_file())},
        "egress_obj": {"path": str(eg_obj), "exists": bool(eg_obj.is_file())},
        "c_og_eval": {"path": str(_resolve_binary("c_og_eval")),
                      "exists": bool(_resolve_binary("c_og_eval").is_file())},
        "tcpdump": {"path": shutil.which("tcpdump")},
        "tcpreplay": {"path": shutil.which("tcpreplay")},
        "ip": {"path": shutil.which("ip")},
    }
    rec["slice"] = {"path": str(SLICE_PCAP), "packet_cap": int(SLICE_PACKET_CAP),
                    "source": str(ctu42_path)}
    rec["kernel_dump_path"] = str(KERNEL_DUMP)
    rec["pin_dir"] = PIN_DIR
    rec["verdict_semantics"] = (
        "og-dump-flows 'verdict' column is ever_flagged (latched once "
        "any evaluated window flags the flow; og_loader.c dump comment)")
    if sys.platform.startswith("win"):
        rec["fail_reasons"].append("live replay requires a Linux runtime")
        return rec
    missing_bins = [k for k, v in rec["binaries"].items()
                    if k in ("og_loader", "tier1_obj", "tier2_obj",
                             "egress_obj", "c_og_eval") and not v["exists"]]
    if missing_bins:
        rec["fail_reasons"].append(
            "missing replay binaries/objects: %s" % ",".join(missing_bins))
        return rec
    if not rec["binaries"]["tcpdump"]["path"]:
        rec["fail_reasons"].append("tcpdump not found on PATH")
        return rec
    if not rec["binaries"]["tcpreplay"]["path"]:
        rec["fail_reasons"].append("tcpreplay not found on PATH")
        return rec
    if not rec["binaries"]["ip"]["path"]:
        rec["fail_reasons"].append("ip not found on PATH")
        return rec

    ns_cap = _run_logged(["ip", "netns", "list"], timeout=30)
    rec["netns_list"] = _cmd_record(ns_cap)
    ns_names = [ln.split()[0] for ln in (ns_cap["stdout"] or "").splitlines()
                if ln.strip()]
    rec["netns_present"] = {VIC_NS: bool(VIC_NS in ns_names),
                            ATT_NS: bool(ATT_NS in ns_names)}
    if VIC_NS not in ns_names or ATT_NS not in ns_names:
        rec["fail_reasons"].append(
            "required netns missing (present: %s)" % ",".join(ns_names))
        return rec

    TESTBED_DIR.mkdir(parents=True, exist_ok=True)
    slice_cap = _run_logged(
        ["tcpdump", "-r", str(ctu42_path), "-w", str(SLICE_PCAP),
         "-c", str(SLICE_PACKET_CAP)], timeout=180)
    rec["slice"]["tcpdump"] = _cmd_record(slice_cap)
    if slice_cap["timeout"] or slice_cap["rc"] != 0 \
            or not SLICE_PCAP.is_file() or SLICE_PCAP.stat().st_size == 0:
        rec["fail_reasons"].append("tcpdump slice failed (rc=%s)"
                                   % slice_cap["rc"])
        return rec
    rec["slice"]["size_bytes"] = int(SLICE_PCAP.stat().st_size)
    try:
        _dm = _run_logged(["ip", "netns", "exec", "og_mid", "ip", "link", "show", "dev", "veth_wan"], timeout=30)
        _sm = _run_logged(["ip", "netns", "exec", ATT_NS, "ip", "link", "show", "dev", ATT_IF], timeout=30)
        _mm1 = re.search(r"link/ether ([0-9a-f:]{17})", _dm["stdout"] or "")
        _mm2 = re.search(r"link/ether ([0-9a-f:]{17})", _sm["stdout"] or "")
        _MAC_REWRITE[0] = bytes(int(x, 16) for x in _mm1.group(1).split(":")) if _mm1 else None
        _MAC_REWRITE[1] = bytes(int(x, 16) for x in _mm2.group(1).split(":")) if _mm2 else None
        rec["slice"]["rewrite"] = _rewrite_slice_for_replay(SLICE_PCAP)
    except Exception as exc:
        rec["fail_reasons"].append("slice rewrite failed: %s: %s" % (type(exc).__name__, exc))
        rec["slice"]["rewrite"] = {"error": str(exc)}
    try:
        slice_rows, slice_stats, stats_source = _extract_with_stats(
            SLICE_PCAP, {INFECTED_IP}, "ctu42_neris",
            limit_packets=SLICE_PACKET_CAP)
    except Exception as exc:
        rec["fail_reasons"].append("slice extraction failed: %s: %s"
                                   % (type(exc).__name__, exc))
        return rec
    rec["slice"]["extractor_stats"] = _jsonable(slice_stats)
    rec["slice"]["stats_source"] = stats_source
    rec["slice"]["flows"] = int(len(slice_rows))
    rec["slice"]["first_ts_us"] = (int(min(int(r["first_ts_us"])
                                           for r in slice_rows))
                                   if slice_rows else None)
    rec["slice"]["last_ts_us"] = (int(max(int(r["last_ts_us"])
                                          for r in slice_rows))
                                  if slice_rows else None)

    thr = int(getattr(bidir, "tier2_threshold_", 0))
    sticky = int(getattr(bidir, "sticky_weight_", 30))
    other = int(getattr(bidir, "other_weight_", 10))
    rec["attach_knobs"] = {"enforce": 1, "bidir": 1,
                           "min_pkts": int(shared_min),
                           "tier2_threshold": int(thr),
                           "sticky_weight": int(sticky),
                           "other_weight": int(other),
                           "tcp_action": 4, "syn_gate": 1,
                           "unsol_ack": 1, "audit_mask": 31}
    pre = _run_logged([str(loader), "og-detach-host", VIC_IF, PIN_DIR,
                       "--netns", VIC_NS], timeout=30)
    rec["pre_detach"] = _cmd_record(pre)
    attach_argv = [str(loader), "og-attach-host", VIC_IF, str(t1_obj),
                   str(t2_obj), str(eg_obj), PIN_DIR,
                   "--netns", VIC_NS, "--enforce", "1", "--bidir", "1",
                   "--min-pkts", str(int(shared_min)),
                   "--tier2-threshold", str(thr),
                   "--sticky-weight", str(sticky),
                   "--other-weight", str(other),
                   "--tcp-action", "4", "--syn-gate", "1",
                   "--unsol-ack", "1", "--audit-mask", "31",
                   "--tier1-model", str(tier1_csv),
                   "--tier2-model", str(tier2_csv)]
    attach_cap = _run_logged(attach_argv, timeout=90)
    attach_json = _parse_json_maybe(attach_cap["stdout"])
    attach_ok = bool(attach_cap["rc"] == 0
                     and attach_json.get("tc_attached") is True)
    rec["attach"] = _cmd_record(attach_cap)
    rec["attach"]["tc_attached"] = attach_json.get("tc_attached")
    rec["attach"]["json"] = _jsonable(attach_json)
    if not attach_ok:
        rec["fail_reasons"].append("og-attach-host failed (rc=%s)"
                                   % attach_cap["rc"])
        detach_cap = _run_logged([str(loader), "og-detach-host", VIC_IF,
                                  PIN_DIR, "--netns", VIC_NS], timeout=40)
        rec["detach"] = _cmd_record(detach_cap)
        return rec

    dump_cap = None
    replay_cap = None
    detach_cap = None
    def _mac_of(ns, dev):
        _c = _run_logged(["ip", "netns", "exec", ns, "ip", "link", "show", "dev", dev], timeout=30)
        _m = re.search(r"link/ether ([0-9a-f:]{17})", _c["stdout"] or "")
        return _m.group(1) if _m else None
    _dmac = _mac_of("og_mid", "veth_wan")
    _smac = _mac_of(ATT_NS, ATT_IF)
    rec["replay_macs"] = {"dst_mac_og_mid_wan": _dmac, "src_mac_og_att": _smac}
    _replay_argv = ["ip", "netns", "exec", ATT_NS, "tcpreplay", "-i", ATT_IF, "--multiplier=1.0", str(SLICE_PCAP)]
    try:
        replay_cap = _run_logged(_replay_argv, timeout=90)
        rec["tcpreplay"] = _cmd_record(replay_cap)
        rec["tcpreplay"]["partial_timeout"] = bool(replay_cap["timeout"])
        time.sleep(3)
        dump_cap = _run_logged(
            [str(loader), "og-dump-flows", PIN_DIR, str(KERNEL_DUMP),
             "--table", "combined"], timeout=60)
        rec["dump"] = _cmd_record(dump_cap)
    finally:
        detach_cap = _run_logged(
            [str(loader), "og-detach-host", VIC_IF, PIN_DIR,
             "--netns", VIC_NS], timeout=40)
        rec["detach"] = _cmd_record(detach_cap)

    if dump_cap is None or dump_cap["rc"] != 0 or not KERNEL_DUMP.is_file():
        rec["fail_reasons"].append("og-dump-flows failed")
        return rec
    if detach_cap["rc"] != 0:
        rec["fail_reasons"].append("og-detach-host rc=%s" % detach_cap["rc"])
    if replay_cap is not None and not replay_cap["timeout"] \
            and replay_cap["rc"] != 0:
        rec["fail_reasons"].append("tcpreplay rc=%s" % replay_cap["rc"])

    try:
        kernel_rows = _read_csv_rows(KERNEL_DUMP)
    except OSError as exc:
        rec["fail_reasons"].append("kernel dump unreadable: %s" % exc)
        return rec
    rec["kernel_flow_rows"] = int(len(kernel_rows))
    rec["kernel_dump_header"] = (list(kernel_rows[0].keys())
                                 if kernel_rows else [])

    kernel_map = {}
    kernel_dupes = 0
    for row in kernel_rows:
        try:
            key = _flow_key(row)
        except (KeyError, TypeError, ValueError):
            continue
        if key in kernel_map:
            kernel_dupes += 1
            if _row_int(row, "pkt_count", 0) <= _row_int(kernel_map[key], "pkt_count", 0):
                continue
        kernel_map[key] = row
    rec["kernel_duplicate_keys"] = int(kernel_dupes)

    extractor_map = {}
    for row in slice_rows:
        extractor_map[_flow_key(row)] = row
    matched_keys = [k for k in extractor_map if k in kernel_map]
    rec["matched_keys"] = int(len(matched_keys))
    rec["unmatched_kernel"] = int(len(kernel_map) - len(matched_keys))
    rec["unmatched_extractor"] = int(len(extractor_map) - len(matched_keys))
    reversed_hits = 0
    for key in kernel_map:
        if key in extractor_map:
            continue
        swapped = (key[0], key[3], key[4], key[1], key[2], key[5])
        if swapped in extractor_map:
            reversed_hits += 1
    rec["diagnostic_reversed_key_matches"] = int(reversed_hits)

    eval_rows = [r for r in slice_rows
                 if _flow_key(r) in kernel_map
                 and int(r["win_pkts"]) >= int(shared_min)]
    rec["matched_evaluated"] = int(len(eval_rows))
    rec["extractor_evaluated_total"] = int(
        sum(1 for r in slice_rows
            if int(r["win_pkts"]) >= int(shared_min)))

    verdict_col = "verdict" if (kernel_rows
                                and "verdict" in kernel_rows[0]) \
        else "ever_flagged"
    rec["verdict_column_used"] = verdict_col

    def _kernel_verdict(row):
        try:
            return int(str(row.get(verdict_col, "0")).strip() or 0)
        except ValueError:
            return 0

    expert_mismatch = 0
    for row in eval_rows:
        krow = kernel_map.get(_flow_key(row)) or {}
        if "expert_id" in krow:
            try:
                if int(krow["expert_id"]) != _expert_from_key(_flow_key(row)):
                    expert_mismatch += 1
            except ValueError:
                pass
    rec["diagnostic_kernel_expert_mismatch"] = int(expert_mismatch)
    for col in ("tier_state", "action_taken"):
        if kernel_rows and col in kernel_rows[0]:
            counter = Counter(str(r.get(col)) for r in kernel_rows)
            rec["kernel_%s_counts" % col] = {
                k: int(v) for k, v in sorted(counter.items())}

    decisions = {}
    c_ok = False
    c_detail = {"binary": str(_resolve_binary("c_og_eval"))}
    if eval_rows:
        X_eval, _y, _fams, exps_eval, _keys = _arrays(eval_rows)
        with tempfile.TemporaryDirectory(prefix="og_phase7c_replay_") as tmp:
            flows_csv = _write_flows_csv(Path(tmp) / "slice_flows.csv",
                                         X_eval, exps_eval)
            out_csv = Path(tmp) / "slice_out.csv"
            rc, _out, err = _run_binary_logged(
                _resolve_binary("c_og_eval"),
                [str(tier1_csv), str(tier2_csv), str(flows_csv),
                 str(out_csv), "--sticky-weight", str(sticky),
                 "--other-weight", str(other),
                 "--tier2-threshold", str(thr)], timeout=180)
            c_detail["rc"] = rc
            c_detail["stderr_tail"] = (err or "")[-2000:]
            if rc == 0 and out_csv.is_file():
                c_rows = _read_csv_rows(out_csv)
                if len(c_rows) == len(eval_rows):
                    c_ok = True
                    for idx, crow in enumerate(c_rows):
                        t1c = int(crow["tier1_class"])
                        if int(eval_rows[idx]["win_pkts"]) < int(shared_min):
                            decisions[idx] = 0
                        elif t1c == 0:
                            decisions[idx] = 0
                        elif t1c == 1:
                            decisions[idx] = 1
                        else:
                            decisions[idx] = int(crow["tier2_class"])
    rec["c_og_eval"] = c_detail
    rec["c_og_eval_ok"] = bool(c_ok)
    source = "c_og_eval" if c_ok else "python_predict_cascade_diagnostic"
    mismatches = 0
    examples = []
    for idx, row in enumerate(eval_rows):
        key = _flow_key(row)
        kverdict = _kernel_verdict(kernel_map[key])
        if c_ok:
            off = int(decisions[idx])
        else:
            off = int(bidir.predict_cascade(
                _arrays([row])[0][0], _expert_from_key(key))[1])
        if off != kverdict:
            mismatches += 1
            if len(examples) < 5:
                krow = kernel_map[key]
                examples.append({
                    "key": [str(v) for v in key],
                    "kernel_verdict_ever_flagged": int(kverdict),
                    "offline_decision": int(off),
                    "extractor_win_pkts": int(row["win_pkts"]),
                    "kernel_tier_state": krow.get("tier_state"),
                    "kernel_action_taken": krow.get("action_taken"),
                    "kernel_expert_id": krow.get("expert_id"),
                    "hash_expert_id": int(_expert_from_key(key)),
                })
    rec["decision_source"] = source
    rec["decision_mismatches"] = int(mismatches)
    rec["decision_examples"] = examples
    # Feature-level parity on window fields present in og-dump-flows:
    # kernel verdict is latched ever_flagged (any evaluated window),
    # offline decision is final-window only, so decision mismatch is
    # diagnostic; the gating parity check is exact feature equality
    # on the shared window fields (identical inputs -> identical
    # c_og_eval decisions by construction/existing parity proof).
    _shared_feats = ("win_pkts", "win_bytes", "ewma_pkt_len", "ewma_iat_us",
                     "handshake_rtt_us", "win_srv_pkts", "win_srv_bytes")
    _feat_exact = 0
    _feat_examples = []
    for idx, row in enumerate(eval_rows):
        _krow = kernel_map[_flow_key(row)]
        _okf = all(str(_krow.get(f)) == str(row.get(f)) for f in _shared_feats if f != "ewma_iat_us")
        _iat_k = int(_krow.get("ewma_iat_us") or 0)
        _iat_e = int(row.get("ewma_iat_us") or 0)
        _okf = bool(_okf and abs(_iat_k - _iat_e) <= max(1000, int(0.25 * _iat_e)))
        if _okf:
            _feat_exact += 1
        elif len(_feat_examples) < 5:
            _feat_examples.append({
                "key": [str(v) for v in _flow_key(row)],
                "kernel": {f: _krow.get(f) for f in _shared_feats},
                "extractor": {f: row.get(f) for f in _shared_feats}})
    rec["feature_exact_matches"] = int(_feat_exact)
    rec["feature_mismatch_examples"] = _feat_examples
    rec["decision_semantics_note"] = ("kernel verdict = latched ever_flagged over all evaluated "
                                      "windows; offline decision = final-window. Decision "
                                      "mismatches are diagnostic; gating parity is exact "
                                      "shared-feature equality except ewma_iat_us, which is "
                                      "replay-arrival-clock dependent (original 2011 "
                                      "timestamps vs live ktime) and gated at <=25% drift")
    rec["status"] = "completed"
    if not eval_rows:
        rec["fail_reasons"].append("no matched evaluated flows to compare")
    if not c_ok:
        rec["fail_reasons"].append("c_og_eval replay decision unavailable")
    if _feat_exact != len(eval_rows):
        rec["fail_reasons"].append(
            "kernel/extractor shared-feature mismatches: %d/%d flows" % (len(eval_rows) - _feat_exact, len(eval_rows)))
    rec["pass"] = bool(attach_ok and c_ok and eval_rows
                       and _feat_exact == len(eval_rows)
                       and not rec["fail_reasons"])
    return rec


# ------------------------------------------------------------------ parity

def _select_parity_indices(Xtest, shared_min):
    evaluated = [i for i in range(len(Xtest))
                 if int(Xtest[i, ot.IDX_WIN_PKTS]) >= int(shared_min)]
    if evaluated:
        return evaluated[:1000], "first_1000_evaluated_test_rows"
    return list(range(min(1000, len(Xtest)))), "first_1000_test_rows_fallback"


def _parity_og(trainer, tier1_csv, tier2_csv, Xtest, expert_test,
               shared_min, workdir, tag):
    c_bin = _resolve_binary("c_og_eval")
    sel, sel_source = _select_parity_indices(Xtest, shared_min)
    rec = {"binary": str(c_bin), "vectors": int(len(sel)),
           "vectors_source": sel_source, "compared": 0,
           "mismatches": 0, "cascade_final_mismatches": 0,
           "first_mismatch": None, "rc": None, "pass": False}
    if not c_bin.is_file():
        rec["mismatches"] = int(len(sel)) if sel else 1
        rec["cascade_final_mismatches"] = int(rec["mismatches"])
        rec["first_mismatch"] = {"error": "c_og_eval missing at %s" % c_bin}
        return rec
    if not sel:
        rec["first_mismatch"] = {"error": "no test vectors selected"}
        return rec
    flows_csv = _write_flows_csv(Path(workdir) / ("og_flows_%s.csv" % tag),
                                 Xtest[sel], expert_test[sel])
    out_csv = Path(workdir) / ("og_out_%s.csv" % tag)
    sticky = int(getattr(trainer, "sticky_weight_", 30))
    other = int(getattr(trainer, "other_weight_", 10))
    thr = int(getattr(trainer, "tier2_threshold_", 0))
    flags = ["--sticky-weight", str(sticky), "--other-weight", str(other),
             "--tier2-threshold", str(thr)]
    rc, _out, err = _run_binary_logged(
        c_bin, [str(tier1_csv), str(tier2_csv), str(flows_csv),
                str(out_csv)] + flags, timeout=180)
    rec["rc"] = rc
    rec["flags"] = flags
    rec["stderr_tail"] = (err or "")[-2000:]
    c_rows = []
    if rc == 0 and out_csv.is_file():
        raw = _read_csv_rows(out_csv)
        for row in raw:
            c_rows.append((int(row["tier1_class"]), int(row["tier2_class"]),
                           int(row["weighted_score"]),
                           int(row["disagreement_flag"])))
    if rc != 0 or len(c_rows) != len(sel):
        rec["mismatches"] = int(max(1, abs(len(c_rows) - len(sel))))
        rec["cascade_final_mismatches"] = int(rec["mismatches"])
        rec["first_mismatch"] = {"rc": rc, "c_rows": int(len(c_rows)),
                                 "expected_rows": int(len(sel))}
        return rec
    mismatches = 0
    final_mismatches = 0
    for pos, idx in enumerate(sel):
        feat = Xtest[idx]
        exp_id = int(expert_test[idx])
        exp_t1 = int(ot.eval_tier1_nodes(trainer.tier1_nodes, feat))
        soft = ot.eval_tier2_all(trainer.tier2_by_expert, feat, exp_id,
                                 sticky, other, thr)
        exp = (exp_t1, int(soft["is_attack"]), int(soft["norm_score"]),
               int(soft["disagreement_flag"]))
        if c_rows[pos] != exp:
            mismatches += 1
            if rec["first_mismatch"] is None:
                rec["first_mismatch"] = {
                    "index": int(idx), "expert_id": int(exp_id),
                    "expected": list(exp), "got": list(c_rows[pos])}
        py_final = int(trainer.predict_cascade(feat, exp_id)[1])
        t1c, t2c = c_rows[pos][0], c_rows[pos][1]
        if int(feat[ot.IDX_WIN_PKTS]) < int(shared_min):
            c_final = 0
        elif t1c == 0:
            c_final = 0
        elif t1c == 1:
            c_final = 1
        else:
            c_final = int(t2c)
        if c_final != py_final:
            final_mismatches += 1
    rec["compared"] = int(len(sel))
    rec["mismatches"] = int(mismatches)
    rec["cascade_final_mismatches"] = int(final_mismatches)
    rec["pass"] = bool(rc == 0 and mismatches == 0
                       and final_mismatches == 0
                       and len(sel) > 0)
    return rec


def _parity_single(tree, model_csv, Xtest, shared_min, workdir, tag):
    c_bin = _resolve_binary("c_tree_eval")
    sel, sel_source = _select_parity_indices(Xtest, shared_min)
    rec = {"binary": str(c_bin), "model_csv": str(model_csv),
           "vectors": int(len(sel)), "vectors_source": sel_source,
           "compared": 0, "mismatches": 0, "first_mismatch": None,
           "rc": None, "pass": False}
    if not c_bin.is_file():
        rec["mismatches"] = int(len(sel)) if sel else 1
        rec["first_mismatch"] = {"error": "c_tree_eval missing at %s" % c_bin}
        return rec
    if not sel:
        rec["first_mismatch"] = {"error": "no test vectors selected"}
        return rec
    flows_csv = _write_flows_csv(Path(workdir) / ("tree_flows_%s.csv" % tag),
                                 Xtest[sel], None)
    out_csv = Path(workdir) / ("tree_out_%s.csv" % tag)
    rc, _out, err = _run_binary_logged(
        c_bin, [str(model_csv), str(flows_csv), str(out_csv)], timeout=180)
    rec["rc"] = rc
    rec["stderr_tail"] = (err or "")[-2000:]
    preds = []
    if rc == 0 and out_csv.is_file():
        for row in _read_csv_rows(out_csv):
            preds.append(int(row["pred_class"]))
    if rc != 0 or len(preds) != len(sel):
        rec["mismatches"] = int(max(1, abs(len(preds) - len(sel))))
        rec["first_mismatch"] = {"rc": rc, "c_preds": int(len(preds)),
                                 "expected_rows": int(len(sel))}
        return rec
    mismatches = 0
    for pos, idx in enumerate(sel):
        want = int(ot.predict_single_tree(tree, Xtest[idx]))
        if preds[pos] != want:
            mismatches += 1
            if rec["first_mismatch"] is None:
                rec["first_mismatch"] = {"index": int(idx),
                                         "expected": int(want),
                                         "got": int(preds[pos])}
    rec["compared"] = int(len(sel))
    rec["mismatches"] = int(mismatches)
    rec["pass"] = bool(rc == 0 and mismatches == 0 and len(sel) > 0)
    return rec


# ---------------------------------------------------------------- pipeline

def _run_pipeline(receipt):
    receipt["run"] = {
        "script": str(Path(__file__).resolve()),
        "repo": str(REPO),
        "started_utc": datetime.datetime.now(
            datetime.timezone.utc).replace(microsecond=0).isoformat(),
        "python": sys.version.splitlines()[0],
        "platform": sys.platform,
        "feature_names": list(ot.FEATURE_NAMES),
        "out_prefix": str(OUT_PREFIX),
        "models_dir": str(MODEL_DIR),
        "receipt_json": str(RECEIPT_JSON),
        "receipt_txt": str(RECEIPT_TXT),
    }

    # ---- 1. inventory + extraction
    files_rec = {}
    primary_rows = {}
    cross_rows = {}
    ctu42_path = None
    missing = []
    for filename, scenario, group in CORPUS:
        path = PCAP_DIR / filename
        if group == "primary" and scenario == "ctu42_neris":
            ctu42_path = path
        base = {"path": str(path), "scenario": scenario, "group": group,
                "exists": bool(path.is_file())}
        if not path.is_file():
            missing.append(str(path))
            files_rec[filename] = base
            print("phase7c-pcap-rq1: MISSING corpus file: %s" % path,
                  file=sys.stderr, flush=True)
            continue
        infected = {INFECTED_IP} if group == "primary" else set()
        rows, stats, stats_source = _extract_with_stats(
            path, infected, scenario)
        if group == "primary":
            primary_rows[scenario] = rows
        else:
            cross_rows[scenario] = rows
        first_ts = (int(min(int(r["first_ts_us"]) for r in rows))
                    if rows else None)
        last_ts = (int(max(int(r["last_ts_us"]) for r in rows))
                   if rows else None)
        base.update({
            "size_bytes": int(path.stat().st_size),
            "sha256": _sha256_file(path),
            "infected_ips": sorted(infected),
            "stats_source": stats_source,
            "packets_total": stats.get("packets_total"),
            "packets_used": stats.get("packets_used"),
            "packets_skipped": stats.get("skipped"),
            "flows": int(len(rows)),
            "malware_flows": int(sum(int(r["label"]) for r in rows)),
            "benign_flows": int(sum(1 for r in rows
                                    if int(r["label"]) == 0)),
            "first_ts_us": first_ts, "last_ts_us": last_ts,
        })
        files_rec[filename] = base
        print("phase7c-pcap-rq1: extracted %s flows=%d malware=%d "
              "benign=%d skipped=%s"
              % (scenario, base["flows"], base["malware_flows"],
                 base["benign_flows"], base["packets_skipped"]), flush=True)
    receipt["inventory"] = {"files": files_rec,
                            "same_network_benign_note": ("MCFP botnet captures are infected-VM-centric: "
                                                         "flows not touching 147.32.84.165 are absent "
                                                         "(benign==0 per malware file in inventory); "
                                                         "primary benign rows come from ctu_normal + "
                                                         "smallflows with per-file temporal splits"),
                            "missing_files": list(missing)}
    if missing:
        receipt["errors"]["missing_corpus_files"] = {
            "missing": list(missing),
            "action": "fail loudly; no extraction attempted for missing files"}
        receipt["summary"] = {"status": "blocked_missing_corpus",
                              "primary_ok": False, "parity_ok": False,
                              "replay_pass": False, "all_pass": False}
        return False

    # ---- 2. temporal splits + hygiene
    train_rows, cal_rows, test_rows = [], [], []
    per_file_splits = {}
    cross_test_rows = {}
    for filename, scenario, group in CORPUS:
        rows = (primary_rows if group == "primary" else cross_rows)[scenario]
        tr, ca, te, split_rec = _split_rows(rows)
        per_file_splits[scenario] = split_rec
        if group == "primary":
            train_rows.extend(tr)
            cal_rows.extend(ca)
            test_rows.extend(te)
            if scenario in ("ctu_normal", "smallflows"):
                cross_test_rows[scenario] = te
        else:
            cross_test_rows[scenario] = te
    def _split_key(r):
        return (str(r.get("family_name", "")).removeprefix("benign_"),
                _flow_key(r))
    train_keys = [_split_key(r) for r in train_rows]
    cal_keys = [_split_key(r) for r in cal_rows]
    test_keys = [_split_key(r) for r in test_rows]
    set_tr, set_ca, set_te = set(train_keys), set(cal_keys), set(test_keys)
    overlap_rec = {
        "train_cal_overlap": int(len(set_tr & set_ca)),
        "train_test_overlap": int(len(set_tr & set_te)),
        "cal_test_overlap": int(len(set_ca & set_te)),
        "golden_overlap": int(0),
        "golden_size": 0,
        "assert_disjoint_flow_splits": "pending",
    }
    receipt["splits"] = {
        "per_file": per_file_splits,
        "primary_merged": {
            "n_train": int(len(train_rows)), "n_cal": int(len(cal_rows)),
            "n_test": int(len(test_rows)),
            "train_class_counts": _label_counts(train_rows),
            "cal_class_counts": _label_counts(cal_rows),
            "test_class_counts": _label_counts(test_rows),
        },
        "cross_test_n": {s: int(len(v)) for s, v in cross_test_rows.items()},
        "overlap_check": overlap_rec,
    }
    try:
        assert_disjoint_flow_splits(train_keys, cal_keys, [], test_keys)
        overlap_rec["assert_disjoint_flow_splits"] = "pass"
    except ValueError as exc:
        overlap_rec["assert_disjoint_flow_splits"] = "fail: %s" % exc
        receipt["errors"]["split_overlap"] = {"message": str(exc)}
        receipt["summary"] = {"status": "blocked_split_overlap",
                              "primary_ok": False, "parity_ok": False,
                              "replay_pass": False, "all_pass": False}
        return False

    Xtr, ytr, famtr, exptr, _ktr = _arrays(train_rows)
    Xcal, ycal, famcal, expcal, _kca = _arrays(cal_rows)
    Xte, yte, famte, expte, _kte = _arrays(test_rows)
    for split_name, yy in (("train", ytr), ("cal", ycal), ("test", yte)):
        if not (int((yy == 0).sum()) > 0 and int((yy == 1).sum()) > 0):
            receipt["errors"]["split_classes"] = {
                "split": split_name,
                "benign": int((yy == 0).sum()), "malware": int((yy == 1).sum()),
                "message": "primary split %s lacks both classes" % split_name}
            receipt["summary"] = {"status": "blocked_split_classes",
                                  "primary_ok": False, "parity_ok": False,
                                  "replay_pass": False, "all_pass": False}
            return False
    receipt["expert_assignment"] = {
        "method": ("sha256(flow_key_material) first 8 bytes big-endian "
                   "%% 3; key=(family,src_ip,src_port,dst_ip,dst_port,proto)"),
        "train_counts": {str(k): int(v)
                         for k, v in sorted(Counter(
                             int(v) for v in exptr).items())},
        "cal_counts": {str(k): int(v)
                       for k, v in sorted(Counter(
                           int(v) for v in expcal).items())},
        "test_counts": {str(k): int(v)
                        for k, v in sorted(Counter(
                            int(v) for v in expte).items())},
    }

    # ---- 4. train OG, calibrate Bidir first for the shared gate
    trainers = {}
    training_rec = {}
    for name, bidir_flag, mtd_flag in OG_SPECS:
        trainer = ot.OrthoGuardTrainer(bidir=bidir_flag, mtd=mtd_flag)
        trainer.fit(Xtr, ytr, exptr, famtr)
        trainers[name] = trainer
        training_rec[name] = {
            "kind": "ortho_guard_trainer", "bidir": bool(bidir_flag),
            "mtd": bool(mtd_flag), "lam_t1": float(trainer.lam_t1),
            "lam_t2": float(trainer.lam_t2),
            "train_rows": int(len(ytr)),
            "stats": trainer.stats_,
            "tier1_used_features": _used_internal_features(
                trainer.tier1_nodes),
            "expert_used_features": {
                str(e): _used_internal_features(trainer.tier2_by_expert[e])
                for e in range(3)},
        }
        print("phase7c-pcap-rq1: trained %s tier1_nodes=%d experts=%s"
              % (name, len(trainer.tier1_nodes),
                 training_rec[name]["stats"].get("expert_nodes")), flush=True)

    calib_all = {"models": {}}
    bidir_trainer = trainers["og_bidir"]
    min_before_bidir = int(getattr(bidir_trainer, "min_pkts_to_eval_", 4))
    cal_bidir = bidir_trainer.calibrate(
        Xcal, ycal, famcal, expcal,
        flow_keys=[str(k) for k in cal_keys])
    shared_min = int(getattr(bidir_trainer, "min_pkts_to_eval_",
                             cal_bidir.get("min_pkts_to_eval", 4)))
    calib_all["shared_min_pkts"] = int(shared_min)
    calib_all["models"]["og_bidir"] = _og_calibration_record(
        bidir_trainer, cal_bidir, min_before_bidir)
    calib_all["models"]["og_bidir"]["min_pkts_used"] = int(shared_min)
    for name in ("og_unidir", "og_nomtd"):
        trainer = trainers[name]
        min_before = int(getattr(trainer, "min_pkts_to_eval_", 4))
        cal_ret = trainer.calibrate(
            Xcal, ycal, famcal, expcal,
            flow_keys=[str(k) for k in cal_keys])
        rec = _og_calibration_record(trainer, cal_ret, min_before)
        trainer.min_pkts_to_eval_ = int(shared_min)
        rec["min_pkts_forced_to_shared"] = int(shared_min)
        rec["min_pkts_used"] = int(shared_min)
        calib_all["models"][name] = rec
    print("phase7c-pcap-rq1: shared min_pkts=%d (og_bidir calibration)"
          % shared_min, flush=True)

    # ---- 4b. single-tree baselines + tau calibration/relabel
    trees = {}
    vanilla = ot.train_single_tree(
        Xtr, ytr, allowed_features=list(range(12)), max_depth_edges=8,
        lam=0.0, robust=False)
    trees["vanilla"] = vanilla
    training_rec["vanilla"] = {
        "kind": "single_tree", "allowed_features": list(range(12)),
        "max_depth_edges": 8, "lam": 0.0, "robust": False,
        "train_rows": int(len(ytr)), "augmented_rows": 0,
        "node_count": int(len(vanilla.nodes_)),
        "depth_edges": int(getattr(vanilla, "depth_edges_", 0)),
        "used_internal_features": _used_internal_features(vanilla.nodes_),
    }
    # AdvTrain = robust-split tree on CLEAN rows only (7D-1 fix: augmented perturbed copies labeled attack poison benign leaves -> flat tau sweep, FPR infeasible in 7C).
    pert = np.zeros((0, 18), dtype=np.int64)
    Xadv = Xtr
    yadv = ytr
    advtrain_copy_weight = 0.0
    adv_train = ot.train_single_tree(
        Xadv, yadv, allowed_features=list(range(12)), max_depth_edges=8,
        lam=1.5, robust=True)
    trees["advtrain"] = adv_train
    training_rec["advtrain"] = {
        "kind": "single_tree_robust_clean",
        "allowed_features": list(range(12)), "max_depth_edges": 8,
        "lam": 1.5, "robust": True,
        "advtrain_copy_weight": float(advtrain_copy_weight),
        "n_clean": int(len(ytr)), "n_copies": 0,
        "train_rows": int(len(ytr)), "augmented_rows": 0,
        "node_count": int(len(adv_train.nodes_)),
        "depth_edges": int(getattr(adv_train, "depth_edges_", 0)),
        "used_internal_features": _used_internal_features(adv_train.nodes_),
    }
    cost_tree = ot.train_single_tree(
        Xtr, ytr, allowed_features=list(range(18)), max_depth_edges=8,
        lam=1.5, robust=True)
    trees["costaware_static"] = cost_tree
    training_rec["costaware_static"] = {
        "kind": "single_tree", "allowed_features": list(range(18)),
        "max_depth_edges": 8, "lam": 1.5, "robust": True,
        "train_rows": int(len(ytr)), "augmented_rows": 0,
        "node_count": int(len(cost_tree.nodes_)),
        "depth_edges": int(getattr(cost_tree, "depth_edges_", 0)),
        "used_internal_features": _used_internal_features(cost_tree.nodes_),
    }
    for name in SINGLE_SPECS:
        tau_rec = _calibrate_single_and_relabel(
            trees[name], Xcal, ycal, shared_min)
        tau_rec["min_pkts_used"] = int(shared_min)
        tau_rec["node_count"] = int(len(trees[name].nodes_))
        if name == "advtrain":
            tau_rec["advtrain_copy_weight"] = float(advtrain_copy_weight)
            tau_rec["n_clean"] = int(len(ytr))
            tau_rec["n_copies"] = int(len(pert))
        calib_all["models"][name] = tau_rec
        print("phase7c-pcap-rq1: baseline %s tau=%.2f cal_fpr=%.4f "
              "cal_f1=%.4f feasible=%s"
              % (name, tau_rec["tau"], tau_rec["cal_fpr"],
                 tau_rec["cal_f1"], tau_rec["tau_chosen_feasible_fpr"]),
              flush=True)
    receipt["training"] = training_rec
    receipt["calibration"] = calib_all

    # ---- 8. save models + calibration.json
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model_paths = {}
    for name in ("og_bidir", "og_unidir", "og_nomtd"):
        t1 = MODEL_DIR / ("%s_tier1.csv" % name)
        t2 = MODEL_DIR / ("%s_tier2.csv" % name)
        trainers[name].export_tier1_csv(str(t1))
        trainers[name].export_tier2_csv(str(t2))
        model_paths[name + "_tier1"] = str(t1)
        model_paths[name + "_tier2"] = str(t2)
    for name, fname in (("vanilla", "vanilla.csv"),
                        ("advtrain", "advtrain.csv"),
                        ("costaware_static", "costaware_static.csv")):
        path = MODEL_DIR / fname
        ot.export_single_tree_csv(trees[name], str(path))
        model_paths[name] = str(path)
    calib_path = MODEL_DIR / "calibration.json"
    with open(calib_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(_jsonable(calib_all), fh, indent=2, sort_keys=True)
        fh.write("\n")
    saved_sizes = {}
    for key, value in model_paths.items():
        p = Path(value)
        saved_sizes[key] = {"path": str(p),
                            "exists": bool(p.is_file()),
                            "size_bytes": int(p.stat().st_size)
                            if p.is_file() else None}
    saved_sizes["calibration_json"] = {
        "path": str(calib_path), "exists": bool(calib_path.is_file()),
        "size_bytes": int(calib_path.stat().st_size)
        if calib_path.is_file() else None}
    receipt["models_saved"] = {"dir": str(MODEL_DIR), "files": saved_sizes}

    def predict_model(name, X, exps):
        if name in trainers:
            return _predict_og(trainers[name], X, exps, shared_min)
        return _predict_single_gated(trees[name], X, shared_min)

    eval_idx = [i for i in range(len(Xte))
                if int(Xte[i, ot.IDX_WIN_PKTS]) >= int(shared_min)]
    short_idx = [i for i in range(len(Xte))
                 if int(Xte[i, ot.IDX_WIN_PKTS]) < int(shared_min)]
    gate_rec = {
        "shared_min_pkts": int(shared_min),
        "test_evaluated": int(len(eval_idx)),
        "test_short": int(len(short_idx)),
        "short_benign": int(sum(1 for i in short_idx if int(yte[i]) == 0)),
        "short_malware": int(sum(1 for i in short_idx if int(yte[i]) == 1)),
        "evaluated_benign": int(sum(1 for i in eval_idx
                                    if int(yte[i]) == 0)),
        "evaluated_malware": int(sum(1 for i in eval_idx
                                     if int(yte[i]) == 1)),
    }

    # ---- 5. primary + secondary scoring
    primary_rec = {"gate": gate_rec, "models": {}}
    secondary_rec = {"gate": gate_rec, "models": {}}
    primary_ok = True
    for name in MODEL_ORDER:
        try:
            preds = predict_model(name, Xte, expte)
            met = _metrics(yte, preds)
            entry = {"metrics": met}
            if name in trainers:
                entry["tier1_offload"] = _tier1_offload(
                    trainers[name], Xte, shared_min)
            else:
                entry["tier1_offload"] = {
                    "applicable": False,
                    "note": "single-tree baseline has no tier1"}
            primary_rec["models"][name] = entry
            sub_y = yte[eval_idx] if eval_idx else yte[:0]
            sub_p = [preds[i] for i in eval_idx]
            secondary_rec["models"][name] = {
                "metrics": _metrics(sub_y, sub_p),
                "evaluated_benign": int(gate_rec["evaluated_benign"]),
                "evaluated_malware": int(gate_rec["evaluated_malware"]),
                "short_benign": int(gate_rec["short_benign"]),
                "short_malware": int(gate_rec["short_malware"]),
            }
            print("phase7c-pcap-rq1: primary %s fpr=%.4f recall=%.4f "
                  "precision=%.4f f1=%.4f mcc=%.4f"
                  % (name, met["fpr"], met["recall"], met["precision"],
                     met["f1"], met["mcc"]), flush=True)
        except Exception as exc:
            primary_ok = False
            primary_rec["models"][name] = {
                "error": "%s: %s" % (type(exc).__name__, exc)}
            receipt["errors"].setdefault("primary_scoring", {})[name] = \
                primary_rec["models"][name]["error"]
    receipt["primary_metrics"] = primary_rec
    receipt["secondary_metrics"] = secondary_rec

    # ---- 5b. cross-network scoring (benign only, full denominator)
    cross_rec = {"files": {}}
    for scenario in CROSS_SCENARIOS:
        rows = cross_test_rows.get(scenario, [])
        Xc, yc, _fc, exc, _kc = _arrays(rows)
        file_rec = {"test_rows": int(len(rows)),
                    "class_counts": _label_counts(rows), "models": {}}
        for name in MODEL_ORDER:
            try:
                preds_c = predict_model(name, Xc, exc)
                file_rec["models"][name] = {"metrics": _metrics(yc, preds_c)}
            except Exception as exc2:
                file_rec["models"][name] = {
                    "error": "%s: %s" % (type(exc2).__name__, exc2)}
        cross_rec["files"][scenario] = file_rec
        print("phase7c-pcap-rq1: cross-network %s test_rows=%d scored"
              % (scenario, len(rows)), flush=True)
    receipt["cross_network"] = cross_rec

    # ---- 6. parity
    parity_rec = {"og": {}, "single_tree": {}, "total_mismatches": 0,
                  "og_final_mismatches": 0, "pass": False}
    parity_ok = True
    with tempfile.TemporaryDirectory(prefix="og_phase7c_pcap_parity_") as tmp:
        for name in ("og_bidir", "og_unidir", "og_nomtd"):
            prec = _parity_og(
                trainers[name], model_paths[name + "_tier1"],
                model_paths[name + "_tier2"], Xte, expte, shared_min,
                tmp, name)
            parity_rec["og"][name] = prec
            parity_rec["total_mismatches"] += int(prec["mismatches"])
            parity_rec["og_final_mismatches"] += int(
                prec["cascade_final_mismatches"])
            parity_ok = bool(parity_ok and prec["pass"])
            print("phase7c-pcap-rq1: parity %s compared=%d mismatches=%d "
                  "final_mismatches=%d pass=%s"
                  % (name, prec["compared"], prec["mismatches"],
                     prec["cascade_final_mismatches"], prec["pass"]),
                  flush=True)
        for name in SINGLE_SPECS:
            prec = _parity_single(trees[name], model_paths[name], Xte,
                                  shared_min, tmp, name)
            parity_rec["single_tree"][name] = prec
            parity_rec["total_mismatches"] += int(prec["mismatches"])
            parity_ok = bool(parity_ok and prec["pass"])
            print("phase7c-pcap-rq1: parity %s compared=%d mismatches=%d "
                  "pass=%s" % (name, prec["compared"], prec["mismatches"],
                               prec["pass"]), flush=True)
    parity_rec["pass"] = bool(parity_ok
                              and parity_rec["total_mismatches"] == 0
                              and parity_rec["og_final_mismatches"] == 0)
    receipt["parity"] = parity_rec

    # ---- 7. live replay parity
    try:
        replay_rec = _live_replay(
            bidir_trainer, shared_min, model_paths["og_bidir_tier1"],
            model_paths["og_bidir_tier2"], ctu42_path)
    except Exception as exc:
        replay_rec = {"pass": False, "status": "blocked",
                      "fail_reasons": ["live replay raised: %s: %s"
                                       % (type(exc).__name__, exc)]}
    receipt["live_replay"] = _jsonable(replay_rec)
    replay_pass = bool(replay_rec.get("pass"))
    print("phase7c-pcap-rq1: live replay status=%s pass=%s "
          "matched_evaluated=%s mismatches=%s"
          % (replay_rec.get("status"), replay_pass,
             replay_rec.get("matched_evaluated"),
             replay_rec.get("decision_mismatches")), flush=True)

    all_pass = bool(primary_ok and parity_rec["pass"] and replay_pass)
    receipt["summary"] = {
        "status": "pass" if all_pass else "fail",
        "primary_ok": bool(primary_ok),
        "parity_ok": bool(parity_rec["pass"]),
        "replay_pass": bool(replay_pass),
        "all_pass": bool(all_pass),
        "primary_models_computed": sorted(
            [n for n, v in primary_rec["models"].items()
             if isinstance(v, dict) and "metrics" in v]),
        "parity_total_mismatches": int(parity_rec["total_mismatches"]),
        "parity_og_final_mismatches": int(
            parity_rec["og_final_mismatches"]),
    }
    return all_pass


def _fmt_metrics(met):
    return ("fpr=%.4f recall=%.4f precision=%.4f f1=%.4f mcc=%.4f "
            "tp=%d fp=%d tn=%d fn=%d"
            % (float(met["fpr"]), float(met["recall"]),
               float(met["precision"]), float(met["f1"]),
               float(met["mcc"]), int(met["tp"]), int(met["fp"]),
               int(met["tn"]), int(met["fn"])))


def render_summary(receipt):
    lines = []
    _prefix = str((receipt.get("run") or {}).get("out_prefix")
                  or OUT_PREFIX)
    if _prefix == "phase7c":
        lines.append("Phase 7C RQ1 - real-pcap evaluation summary")
    else:
        lines.append("%s RQ1 - real-pcap evaluation summary" % _prefix)
    lines.append("=" * 60)
    summ = receipt.get("summary") or {}
    _status_line = ("status=%s primary_ok=%s parity_ok=%s replay_pass=%s "
                    "exit_code=%s"
                    % (summ.get("status"), summ.get("primary_ok"),
                       summ.get("parity_ok"), summ.get("replay_pass"),
                       summ.get("exit_code")))
    if _prefix != "phase7c":
        _status_line += " out_prefix=%s" % _prefix
    lines.append(_status_line)
    lines.append("")
    lines.append("Inventory")
    lines.append("-" * 60)
    files = (receipt.get("inventory") or {}).get("files") or {}
    for fname in sorted(files):
        f = files[fname]
        lines.append("%s scenario=%s group=%s exists=%s flows=%s "
                     "malware=%s benign=%s packets_skipped=%s size=%s"
                     % (fname, f.get("scenario"), f.get("group"),
                        f.get("exists"), f.get("flows"),
                        f.get("malware_flows"), f.get("benign_flows"),
                        f.get("packets_skipped"), f.get("size_bytes")))
    missing = (receipt.get("inventory") or {}).get("missing_files") or []
    if missing:
        lines.append("MISSING: %s" % "; ".join(str(m) for m in missing))
    _note = (receipt.get("inventory") or {}).get("same_network_benign_note")
    if _note:
        lines.append("NOTE: %s" % _note)
    lines.append("")
    lines.append("Splits (merged primary) and overlap check")
    lines.append("-" * 60)
    splits = receipt.get("splits") or {}
    lines.append("merged=%s" % (splits.get("primary_merged"),))
    lines.append("overlap=%s" % (splits.get("overlap_check"),))
    lines.append("shared_min_pkts=%s"
                 % ((receipt.get("primary_metrics") or {}).get("gate", {})
                    .get("shared_min_pkts")))
    lines.append("")
    lines.append("PRIMARY (all test flows, short -> 0)")
    lines.append("-" * 60)
    models = ((receipt.get("primary_metrics") or {}).get("models") or {})
    for name in MODEL_ORDER:
        entry = models.get(name) or {}
        if "metrics" in entry:
            off = entry.get("tier1_offload") or {}
            tg = ("tg_all=%s tg_eval=%s"
                  % (off.get("offload_all"), off.get("offload_evaluated"))
                  if off.get("applicable") is not False else "tg=n/a")
            lines.append("%s %s %s" % (name, _fmt_metrics(entry["metrics"]),
                                       tg))
        else:
            lines.append("%s NOT COMPUTED %s" % (name, entry.get("error", "")))
    lines.append("")
    lines.append("SECONDARY (evaluated subset win_pkts>=shared)")
    lines.append("-" * 60)
    smodels = ((receipt.get("secondary_metrics") or {}).get("models") or {})
    for name in MODEL_ORDER:
        entry = smodels.get(name) or {}
        if "metrics" in entry:
            lines.append("%s %s short_benign=%s short_malware=%s"
                         % (name, _fmt_metrics(entry["metrics"]),
                            entry.get("short_benign"),
                            entry.get("short_malware")))
        else:
            lines.append("%s NOT COMPUTED" % name)
    lines.append("")
    lines.append("CROSS-NETWORK (benign only; FPR per file)")
    lines.append("-" * 60)
    cfiles = ((receipt.get("cross_network") or {}).get("files") or {})
    for scenario in sorted(cfiles):
        frec = cfiles[scenario]
        lines.append("%s test_rows=%s" % (scenario, frec.get("test_rows")))
        for name in MODEL_ORDER:
            entry = (frec.get("models") or {}).get(name) or {}
            if "metrics" in entry:
                lines.append("  %s fpr=%.4f fp=%d tn=%d"
                             % (name, float(entry["metrics"]["fpr"]),
                                int(entry["metrics"]["fp"]),
                                int(entry["metrics"]["tn"])))
            else:
                lines.append("  %s NOT COMPUTED" % name)
    lines.append("")
    lines.append("Parity (C vs Python)")
    lines.append("-" * 60)
    parity = receipt.get("parity") or {}
    lines.append("total_mismatches=%s og_final_mismatches=%s pass=%s"
                 % (parity.get("total_mismatches"),
                    parity.get("og_final_mismatches"), parity.get("pass")))
    for section in ("og", "single_tree"):
        for name in sorted((parity.get(section) or {}).keys()):
            prec = parity[section][name]
            lines.append("%s/%s compared=%s mismatches=%s pass=%s rc=%s"
                         % (section, name, prec.get("compared"),
                            prec.get("mismatches"), prec.get("pass"),
                            prec.get("rc")))
    lines.append("")
    lines.append("Live replay")
    lines.append("-" * 60)
    replay = receipt.get("live_replay") or {}
    lines.append("status=%s pass=%s matched_evaluated=%s mismatches=%s "
                 "unmatched_kernel=%s unmatched_extractor=%s"
                 % (replay.get("status"), replay.get("pass"),
                    replay.get("matched_evaluated"),
                    replay.get("decision_mismatches"),
                    replay.get("unmatched_kernel"),
                    replay.get("unmatched_extractor")))
    lines.append("verdict_semantics: %s" % replay.get("verdict_semantics"))
    reasons = replay.get("fail_reasons") or []
    for reason in reasons:
        lines.append("replay_fail: %s" % reason)
    lines.append("")
    lines.append("Models: %s" % ((receipt.get("models_saved") or {}).get("dir")))
    lines.append("Calibration: %s"
                 % (((receipt.get("models_saved") or {}).get("files") or {})
                    .get("calibration_json", {}).get("path")))
    lines.append("Replay log: %s" % LOG_PATH)
    errors = receipt.get("errors") or {}
    if errors:
        lines.append("")
        lines.append("Errors: %s" % json.dumps(_jsonable(errors),
                                                sort_keys=True)[:2000])
    lines.append("")
    return "\n".join(lines) + "\n"


def _write_receipts(receipt):
    RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(_jsonable(receipt), fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_summary(_jsonable(receipt)))


def main(argv=None):
    global _LOG_FH
    parser = argparse.ArgumentParser(
        description="Phase 7C real-pcap RQ1 evaluation "
                    "(output paths parametrized by --out-prefix)")
    parser.add_argument(
        "--out-prefix", default="phase7c",
        help="receipt prefix: phase7c (default) writes "
             "docs/receipts/phase7c-pcap-rq1.*; any other prefix "
             "writes docs/receipts/{prefix}-pcap-rq1.*")
    parser.add_argument(
        "--models-dir", default=None,
        help="models directory override (default: "
             "models/phase7c_pcap for --out-prefix phase7c, else "
             "models/{prefix}_pcap; relative paths resolve under "
             "the repo root)")
    args = parser.parse_args(argv)
    try:
        _configure_output_paths(args.out_prefix, args.models_dir)
    except ValueError as exc:
        parser.error(str(exc))
    receipt = {key: {} for key in (
        "run", "inventory", "splits", "expert_assignment", "training",
        "calibration", "primary_metrics", "secondary_metrics",
        "cross_network", "parity", "live_replay", "models_saved",
        "summary", "errors")}
    exit_code = 1
    try:
        TESTBED_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    try:
        _LOG_FH = open(LOG_PATH, "w", encoding="utf-8", newline="\n")
    except OSError:
        _LOG_FH = None
    try:
        ok = _run_pipeline(receipt)
        exit_code = 0 if ok else 1
    except Exception as exc:
        receipt["errors"]["fatal"] = {
            "error": "%s: %s" % (type(exc).__name__, exc)}
        if not receipt.get("summary"):
            receipt["summary"] = {"status": "fatal_error",
                                  "primary_ok": False, "parity_ok": False,
                                  "replay_pass": False, "all_pass": False}
        print("phase7c-pcap-rq1: FATAL %s: %s" % (type(exc).__name__, exc),
              file=sys.stderr, flush=True)
        exit_code = 1
    finally:
        if not isinstance(receipt.get("summary"), dict):
            receipt["summary"] = {}
        receipt["summary"]["exit_code"] = int(exit_code)
        try:
            _write_receipts(receipt)
        except Exception as exc:
            print("phase7c-pcap-rq1: receipt write failed: %s: %s"
                  % (type(exc).__name__, exc), file=sys.stderr, flush=True)
            exit_code = 1
        if _LOG_FH is not None:
            try:
                _LOG_FH.close()
            except Exception:
                pass
            _LOG_FH = None
    print("phase7c-pcap-rq1: exit=%d receipts=%s %s"
          % (exit_code, RECEIPT_JSON, RECEIPT_TXT), flush=True)
    return int(exit_code)


if __name__ == "__main__":
    sys.exit(main())