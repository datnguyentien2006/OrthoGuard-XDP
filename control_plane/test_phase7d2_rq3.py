#!/usr/bin/env python3
"""Phase 7D-2 RQ3 unit tests (Brief B5).

Unit mode only (--mode unit): prints one JSON object
{"unit": {..., "pass": bool}} and exits 0 iff every check passes,
1 otherwise. Stdlib + numpy; importing this module has no side
effects. All inputs are synthetic (temp files outside the tree via
tempfile); no live testbed / NetNS / XDP mutation happens here.
Sibling style after test_phase7d1_align.py.

Checks:

1. forensic_tailer -- ForensicLogTailer on a temp og_forensic
   pipe log (11 fields): start_at_eof leakage (pre-EOF lines
   unseen), poll of new complete lines, exact
   (src_ip, src_port, server_port) index via outcome_for /
   snapshot, malformed-line counting, a trailing partial line
   held until its newline arrives, and truncation reset (file
   shrinks below the tracked offset -> re-read from 0, previously
   indexed records kept).

2. outcome_oracle -- OutcomeOracle.label_events current
   shape {"labels": [{"index", "label", "confidence", "reason",
   "action_policy"}], "counts": {...}, "noise_flips", "noise_eta"}:
   flash-crowd 200 (request_time 0.5) labelled benign >=0.90 despite
   other tuples carrying slow 408s (no global/saturation input
   exists); exact slow 408 attack >=0.90; short-chaos 408
   (request_time 1.2) ABSTAIN; no exact forensic match ABSTAIN for
   dst_port 8443 and 9443 alike (no port-based guess, including a
   same-(src,port) outcome on a different server port); NDR triage
   feed label 1 -> attack with action_policy SOFT_RATE_LIMIT and
   label 0 -> benign; large-asset slow-read clause (status 499,
   request_time 8, request_length 200000, bytes_sent 50000,
   /assets/large...) -> attack; ungated mode no-match -> benign
   0.5 fallback_ungated, never attack; noise_eta=1.0 flips every
   matched label, excludes ABSTAIN, and is reproducible under a
   seeded RNG (identical labels on replicate run).

3. continual_hygiene -- ContinualLearner disjoint managed
   sets (replay_val vs replay_train/cal_clean/golden_canary, 4-way
   via seed_hygiene on the stored flow keys); synthetic separable
   geometry (7C-style constant clusters, see _cluster_row): a clean
   guarded wave ACCEPTs, and a poisoned guarded wave (copies of the
   golden-benign cluster relabelled attack, which moves the
   candidate split so golden benign rows route to the attack leaf
   -- candidate golden FPR 1.0) REJECT_ROLLBACKs with the incumbent
   trainer object and replay_train byte-identical; cal_clean and
   golden_canary fingerprints/lengths unchanged across waves;
   used_indices consistent (ACCEPT: len == rows merged into
   replay_train; REJECT: len == new_rows_used actually trained on);
   evaluate/evaluate_rows smoke on the incumbent; an unguarded
   smoke wave on a fresh learner (guards_checked is False).

4. circuit_breaker -- pure circuit_breaker.evaluate trips:
   RST surge with http_408_499==0 (reason names RST), probe drop
   without surge, probe drop WITH surge (>=5 408/499) does not
   trip, 5xx-rate trip; RuntimeCircuitBreaker.run_burn_in with
   fake stats/forensic/clock/sleep/rollback: RST-jump sequence
   trips, rollback_fn records the safe-bank call and the result
   verifies (tripped, rollback_verified, trip_detected_ms > 0);
   a clean fake sequence runs to duration with no trip and no
   rollback call.

5. affinity -- continual_learner CLI child affinity recording.
   If taskset and os.sched_getaffinity are available (the
   primary WSL run), the retrain CLI is launched for real via
   taskset -c 0 on tiny synthetic CSVs in a temp dir and the
   JSON report must carry child_pid > 0 and
   child_cpu_affinity == [0]. On a host without taskset (Windows):
   the check is labelled source+CLI-logic only
   (affinity_source_only=True): the learner source must contain
   the sched_getaffinity recording of child_pid /
   child_cpu_affinity, and the CLI is still run without taskset
   (child_cpu_affinity recorded as the host fallback list, [] on
   Windows). Never reported as a real taskset pass.

6. regression_7d1 -- subprocess run of
   test_phase7d1_align.py --mode unit via sys.executable;
   exit code must be 0 and its parsed unit pass must be True. The
   data_plane eval binaries must exist on disk first; a missing
   binary fails loudly here (primary builds them first).
"""

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import circuit_breaker as cb  # noqa: E402
import continual_learner as cl  # noqa: E402
import seed_hygiene  # noqa: E402
import victim_telemetry as vt  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
DATA_PLANE = REPO / "data_plane"
TEST_7D1 = Path(__file__).resolve().parent / "test_phase7d1_align.py"
LEARNER_PATH = Path(__file__).resolve().parent / "continual_learner.py"

CLUSTER_BENIGN = (800, 30, 5000)
CLUSTER_ATTACK = (40, 10, 100000)
CLUSTER_GOLDEN = (400, 10, 5000)


def _cluster_row(ewma, pkts, duration):
    return np.array([
        ewma * pkts, ewma, max(40, ewma - 20), ewma + 20, 40, 0,
        pkts, duration, 500, 400, 600, 200, 20000, 2, 8, 10,
        15000, 150], dtype=np.int64)


def _rows(entries, prefix):
    X, y, families, keys = [], [], [], []
    n = 0
    for count, ewma, pkts, dur, label, fam in entries:
        for _ in range(int(count)):
            X.append(_cluster_row(int(ewma), int(pkts), int(dur)))
            y.append(int(label))
            families.append(str(fam))
            keys.append(("%s-%d" % (prefix, n), 40000 + n,
                         "10.0.0.2", 8080, 6))
            n += 1
    return {"X": np.array(X, dtype=np.int64).reshape(-1, 18),
            "y": np.array(y, dtype=np.int64),
            "families": families,
            "expert_ids": np.zeros(len(y), dtype=np.int64),
            "flow_keys": keys}


def _rows_fingerprint(rows):
    h = hashlib.sha256()
    h.update(np.asarray(rows.get("X"), dtype=np.int64).tobytes())
    h.update(np.asarray(rows.get("y"), dtype=np.int64).tobytes())
    for fam in rows.get("families") or []:
        h.update(str(fam).encode("utf-8"))
    for key in rows.get("flow_keys") or []:
        h.update(str(key).encode("utf-8"))
    return h.hexdigest()


def _make_learner_sets():
    b = CLUSTER_BENIGN
    a = CLUSTER_ATTACK
    g = CLUSTER_GOLDEN
    replay_train = _rows([(60, b[0], b[1], b[2], 0, "benign_normal"),
                          (60, a[0], a[1], a[2], 1, "http_flood")],
                         "train")
    replay_val = _rows([(20, b[0], b[1], b[2], 0, "benign_normal"),
                        (40, a[0], a[1], a[2], 1, "http_flood")],
                       "val")
    cal_clean = _rows([(40, b[0], b[1], b[2], 0, "benign_normal"),
                       (40, a[0], a[1], a[2], 1, "http_flood")],
                      "cal")
    golden = _rows([(80, g[0], g[1], g[2], 0, "benign_normal")],
                   "gold")
    return replay_train, replay_val, cal_clean, golden


def _make_learner():
    replay_train, replay_val, cal_clean, golden = _make_learner_sets()
    return cl.ContinualLearner(replay_train=replay_train,
                               replay_val=replay_val,
                               cal_clean=cal_clean,
                               golden_canary=golden, seed=42)


def _forensic_line(src, sport, server_port, status, req_time,
                   req_len, bytes_sent, uri):
    fields = ["2026-12-13T00:00:00+00:00", str(src), str(int(sport)),
              str(int(server_port)), str(int(status)),
              "%.3f" % float(req_time), str(int(req_len)),
              str(int(bytes_sent)), "HTTP/1.1", "victim.test",
              str(uri)]
    return "|".join(fields) + "\n"


def _forensic_tailer_unit():
    detail = {}
    with tempfile.TemporaryDirectory(prefix="og_b5_tailer_") as tmp:
        path = Path(tmp) / "access.log"
        pre200 = _forensic_line("10.1.0.1", 51001, 8080, 200, 0.4,
                                120, 5432, "/pre-ok")
        pre408 = _forensic_line("10.1.0.2", 51002, 8080, 408, 15.0,
                                120, 0, "/pre-slow")
        path.write_text(pre200 + pre408, encoding="utf-8")
        tailer = vt.ForensicLogTailer(str(path))
        tailer.start_at_eof()
        poll0 = tailer.poll()
        detail["pre_eof_poll_count"] = int(len(poll0))
        detail["pre_eof_records"] = int(len(tailer.records))
        detail["pre_eof_snapshot_keys"] = int(len(tailer.snapshot()))
        detail["pre_eof_outcome_200"] = int(len(
            tailer.outcome_for("10.1.0.1", 51001, 8080)))
        leakage_ok = bool(poll0 == [] and len(tailer.records) == 0
                          and len(tailer.snapshot()) == 0)
        post200 = _forensic_line("10.1.0.9", 51010, 8080, 200, 0.5,
                                 120, 5432, "/index.html")
        malformed = "!!! not an og_forensic line !!!\n"
        post408 = _forensic_line("10.1.0.10", 51011, 8080, 408, 15.0,
                                 120, 0, "/slow")
        post500 = _forensic_line("10.1.0.11", 51012, 8080, 500, 1.0,
                                 120, 10, "/err")
        partial = _forensic_line("10.1.0.12", 51013, 8080, 200, 0.2,
                                 64, 100, "/partial")[:-1]
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(post200 + malformed + post408 + post500 + partial)
        poll1 = tailer.poll()
        detail["poll1_count"] = int(len(poll1))
        detail["poll1_statuses"] = [int(r.get("status"))
                                    for r in poll1]
        detail["malformed_after_poll1"] = int(tailer.malformed_count)
        partial_before = tailer.outcome_for("10.1.0.12", 51013, 8080)
        detail["partial_before_newline_count"] = int(len(partial_before))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n")
        poll2 = tailer.poll()
        detail["poll2_count"] = int(len(poll2))
        snap = tailer.snapshot()
        expected_keys = {("10.1.0.9", 51010, 8080),
                         ("10.1.0.10", 51011, 8080),
                         ("10.1.0.11", 51012, 8080),
                         ("10.1.0.12", 51013, 8080)}
        detail["snapshot_keys"] = sorted(
            ["%s:%d:%d" % k for k in snap.keys()])
        exact200 = tailer.outcome_for("10.1.0.9", 51010, 8080)
        wrong_port = tailer.outcome_for("10.1.0.9", 51010, 8443)
        no_server = tailer.outcome_for("10.1.0.9", 51010)
        detail["exact_tuple_count"] = int(len(exact200))
        detail["exact_tuple_status"] = (int(exact200[0]["status"])
                                        if exact200 else None)
        detail["exact_tuple_uri"] = (str(exact200[0].get("path"))
                                     if exact200 else None)
        detail["wrong_server_port_count"] = int(len(wrong_port))
        detail["no_server_port_count"] = int(len(no_server))
        deltas = tailer.window_deltas()
        detail["window_deltas"] = {str(k): int(v)
                                   for k, v in deltas.items()}
        offset_before_trunc = int(tailer.offset)
        detail["offset_before_truncation"] = offset_before_trunc
        trunc_line = _forensic_line("10.7.7.7", 51111, 8080, 200, 0.3,
                                    64, 200, "/after-trunc")
        path.write_text(trunc_line, encoding="utf-8")
        detail["truncated_file_size"] = int(path.stat().st_size)
        trunc_size = int(path.stat().st_size)
        poll3 = tailer.poll()
        detail["poll_after_truncation_count"] = int(len(poll3))
        detail["poll_after_truncation_statuses"] = [
            int(r.get("status")) for r in poll3]
        detail["offset_after_truncation"] = int(tailer.offset)
        detail["malformed_after_truncation"] = int(
            tailer.malformed_count)
        trunc_out = tailer.outcome_for("10.7.7.7", 51111, 8080)
        kept_out = tailer.outcome_for("10.1.0.9", 51010, 8080)
        detail["truncated_tuple_count"] = int(len(trunc_out))
        detail["kept_pre_truncation_tuple_count"] = int(len(kept_out))
        detail["records_total"] = int(len(tailer.records))
        ok = bool(leakage_ok
                  and len(poll1) == 3
                  and [int(r.get("status")) for r in poll1] == [200, 408, 500]
                  and int(tailer.malformed_count) == 1
                  and len(partial_before) == 0
                  and len(poll2) == 1
                  and set(snap.keys()) == expected_keys
                  and len(exact200) == 1
                  and int(exact200[0]["status"]) == 200
                  and str(exact200[0].get("path")) == "/index.html"
                  and len(wrong_port) == 0
                  and len(no_server) == 1
                  and int(deltas.get("http_200_count")) == 2
                  and int(deltas.get("http_408_499_count")) == 1
                  and int(deltas.get("http_5xx_count")) == 1
                  and int(deltas.get("malformed_count")) == 1
                  and offset_before_trunc > trunc_size
                  and len(poll3) == 1
                  and int(poll3[0]["status"]) == 200
                  and len(trunc_out) == 1
                  and len(kept_out) == 1)
        detail["pass"] = bool(ok)
        return detail


def _event(src, sport, dport):
    return {"src_ip": str(src), "src_port": int(sport),
            "dst_ip": "10.10.2.2", "dst_port": int(dport), "proto": 6}


def _outcome(src, sport, server_port, status, req_time, req_len,
             bytes_sent, uri):
    return {"src_ip": str(src), "src_port": int(sport),
            "server_port": int(server_port), "dst_port": int(server_port),
            "status": int(status), "request_time": float(req_time),
            "request_length": int(req_len),
            "bytes_sent": int(bytes_sent),
            "request_uri": str(uri), "path": str(uri)}


def _outcome_oracle_unit():
    sub = {}

    def _check(name, fn):
        try:
            sub[name] = fn()
        except Exception as exc:
            sub[name] = {"pass": False,
                         "error": "%s: %s" % (type(exc).__name__, exc)}

    def _flash():
        ev_flash = _event("10.2.0.1", 52001, 8080)
        ev_other = _event("10.2.0.2", 52002, 8080)
        forensic = [
            _outcome("10.2.0.1", 52001, 8080, 200, 0.5, 120, 5432,
                     "/index.html"),
            _outcome("10.2.0.2", 52002, 8080, 408, 15.0, 120, 0,
                     "/slow"),
            _outcome("10.2.0.3", 52003, 8080, 408, 20.0, 120, 0,
                     "/slow2"),
        ]
        res = vt.OutcomeOracle.label_events([ev_flash, ev_other],
                                            forensic)
        lab = res["labels"]
        ok = bool(len(lab) == 2 and lab[0]["label"] == 0
                  and float(lab[0]["confidence"]) >= 0.90
                  and lab[0]["reason"] == "forensic_200"
                  and lab[1]["label"] == 1
                  and float(lab[1]["confidence"]) >= 0.90
                  and res["counts"] == {"attack": 1, "benign": 1,
                                        "abstain": 0})
        return {"labels": lab, "counts": res["counts"], "pass": ok}

    def _exact408():
        ev = _event("10.2.1.1", 52101, 8080)
        forensic = [_outcome("10.2.1.1", 52101, 8080, 408, 15.0, 120,
                             0, "/slow")]
        res = vt.OutcomeOracle.label_events([ev], forensic)
        lab = res["labels"][0]
        ok = bool(lab["label"] == 1
                  and float(lab["confidence"]) >= 0.90
                  and lab["reason"] == "forensic_408_499_slow")
        return {"label_record": lab, "pass": ok}

    def _short408():
        ev = _event("10.2.2.1", 52201, 8080)
        forensic = [_outcome("10.2.2.1", 52201, 8080, 408, 1.2, 120,
                             0, "/chaos")]
        res = vt.OutcomeOracle.label_events([ev], forensic)
        lab = res["labels"][0]
        ok = bool(lab["label"] == "ABSTAIN"
                  and res["counts"]["abstain"] == 1)
        return {"label_record": lab, "pass": ok}

    def _no_match():
        ev_tls = _event("10.2.3.1", 52301, 8443)
        ev_other = _event("10.2.3.9", 52309, 9443)
        forensic = [_outcome("10.2.3.1", 52301, 8080, 408, 15.0, 120,
                             0, "/slow")]
        res = vt.OutcomeOracle.label_events([ev_tls, ev_other],
                                            forensic)
        lab = res["labels"]
        ok = bool(len(lab) == 2
                  and lab[0]["label"] == "ABSTAIN"
                  and lab[0]["reason"] == "no_forensic_match"
                  and lab[1]["label"] == "ABSTAIN"
                  and lab[1]["reason"] == "no_forensic_match"
                  and res["counts"]["abstain"] == 2)
        return {"labels": lab, "counts": res["counts"], "pass": ok}

    def _ndr():
        ev_atk = _event("10.2.4.1", 52401, 8443)
        ev_ben = _event("10.2.4.2", 52402, 9443)
        feed = {("10.2.4.1", 52401): {"label": 1},
                ("10.2.4.2", 52402): {"label": 0, "confidence": 0.93}}
        res = vt.OutcomeOracle.label_events([ev_atk, ev_ben], [],
                                            ndr_triage_feed=feed)
        lab = res["labels"]
        ok = bool(len(lab) == 2
                  and lab[0]["label"] == 1
                  and lab[0]["action_policy"] == "SOFT_RATE_LIMIT"
                  and float(lab[0]["confidence"]) >= 0.85
                  and lab[0]["reason"] == "ndr_triage"
                  and lab[1]["label"] == 0
                  and float(lab[1]["confidence"]) >= 0.90
                  and lab[1]["action_policy"] is None)
        return {"labels": lab, "counts": res["counts"], "pass": ok}

    def _large_asset():
        ev = _event("10.2.5.1", 52501, 8080)
        forensic = [_outcome("10.2.5.1", 52501, 8080, 499, 8.0, 200000,
                             50000, "/assets/large.bin")]
        res = vt.OutcomeOracle.label_events([ev], forensic)
        lab = res["labels"][0]
        ok = bool(lab["label"] == 1
                  and float(lab["confidence"]) >= 0.90)
        return {"label_record": lab, "pass": ok}

    def _ungated():
        ev_none = _event("10.2.6.1", 52601, 8443)
        ev_short = _event("10.2.6.2", 52602, 8080)
        forensic = [_outcome("10.2.6.2", 52602, 8080, 408, 1.2, 120,
                             0, "/chaos")]
        res = vt.OutcomeOracle.label_events(
            [ev_none, ev_short], forensic, confidence_gating=False)
        lab = res["labels"]
        ok = bool(len(lab) == 2
                  and all(rec["label"] == 0 for rec in lab)
                  and all(float(rec["confidence"]) == 0.5 for rec in lab)
                  and all(rec["reason"] == "fallback_ungated"
                          for rec in lab)
                  and res["counts"] == {"attack": 0, "benign": 2,
                                        "abstain": 0})
        return {"labels": lab, "counts": res["counts"], "pass": ok}

    def _noise():
        events, forensic = [], []
        for i in range(10):
            src = "10.2.7.%d" % (i + 1)
            sport = 52701 + i
            events.append(_event(src, sport, 8080))
            if i % 2 == 0:
                forensic.append(_outcome(src, sport, 8080, 408, 15.0,
                                         120, 0, "/slow"))
            else:
                forensic.append(_outcome(src, sport, 8080, 200, 0.5,
                                         120, 500, "/index.html"))
        abstain_ev = _event("10.2.7.99", 52799, 8443)
        events.insert(5, abstain_ev)
        base = vt.OutcomeOracle.label_events(events, forensic)
        base_labels = [rec["label"] for rec in base["labels"]]
        flip1 = vt.OutcomeOracle.label_events(
            events, forensic, noise_eta=1.0, rng=random.Random(99))
        flip2 = vt.OutcomeOracle.label_events(
            events, forensic, noise_eta=1.0, rng=random.Random(99))
        half1 = vt.OutcomeOracle.label_events(
            events, forensic, noise_eta=0.5, rng=random.Random(7))
        half2 = vt.OutcomeOracle.label_events(
            events, forensic, noise_eta=0.5, rng=random.Random(7))
        flip_labels = [rec["label"] for rec in flip1["labels"]]
        expected = []
        for lab in base_labels:
            if lab == "ABSTAIN":
                expected.append("ABSTAIN")
            else:
                expected.append(0 if lab == 1 else 1)
        ok = bool(int(flip1["noise_flips"]) == 10
                  and int(flip1["counts"]["abstain"]) == 1
                  and flip_labels == expected
                  and flip1["labels"] == flip2["labels"]
                  and int(flip2["noise_flips"]) == 10
                  and half1["labels"] == half2["labels"]
                  and int(half1["counts"]["abstain"]) == 1
                  and int(base["counts"]["abstain"]) == 1)
        return {"matched_non_abstain": 10,
                "base_labels": [str(v) for v in base_labels],
                "eta1_labels": [str(v) for v in flip_labels],
                "eta1_noise_flips": int(flip1["noise_flips"]),
                "eta1_replicate_equal": bool(
                    flip1["labels"] == flip2["labels"]),
                "eta05_noise_flips": int(half1["noise_flips"]),
                "eta05_replicate_equal": bool(
                    half1["labels"] == half2["labels"]),
                "abstain_preserved": bool(
                    int(flip1["counts"]["abstain"]) == 1
                    and int(half1["counts"]["abstain"]) == 1),
                "pass": ok}

    _check("flash_crowd_200_benign", _flash)
    _check("exact_408_attack", _exact408)
    _check("short_chaos_408_abstain", _short408)
    _check("no_match_no_port_guess", _no_match)
    _check("ndr_feed", _ndr)
    _check("large_asset_slow_read", _large_asset)
    _check("ungated_fallback", _ungated)
    _check("noise_eta_deterministic", _noise)
    keys = ["flash_crowd_200_benign", "exact_408_attack",
            "short_chaos_408_abstain", "no_match_no_port_guess",
            "ndr_feed", "large_asset_slow_read", "ungated_fallback",
            "noise_eta_deterministic"]
    sub["pass"] = bool(all(bool(sub[k].get("pass")) for k in keys))
    return sub


def _continual_hygiene_unit():
    b = CLUSTER_BENIGN
    a = CLUSTER_ATTACK
    g = CLUSTER_GOLDEN
    learner = _make_learner()

    def _key_set(rows):
        return set(tuple(k) for k in rows.get("flow_keys") or [])

    train_keys = _key_set(learner.replay_train)
    val_keys = _key_set(learner.replay_val)
    cal_keys = _key_set(learner.cal_clean)
    golden_keys = _key_set(learner.golden_canary)
    named = [("replay_train", train_keys), ("replay_val", val_keys),
             ("cal_clean", cal_keys), ("golden_canary", golden_keys)]
    overlaps = {}
    disjoint_ok = True
    for i in range(len(named)):
        for j in range(i + 1, len(named)):
            ov = len(named[i][1] & named[j][1])
            overlaps["%s_vs_%s" % (named[i][0], named[j][0])] = int(ov)
            if ov:
                disjoint_ok = False
    seed_hygiene_ok = False
    seed_hygiene_error = None
    try:
        seed_hygiene.assert_disjoint_flow_splits(
            list(learner.replay_train.get("flow_keys") or []),
            list(learner.cal_clean.get("flow_keys") or []),
            list(learner.golden_canary.get("flow_keys") or []),
            list(learner.replay_val.get("flow_keys") or []))
        seed_hygiene_ok = True
    except Exception as exc:
        seed_hygiene_error = "%s: %s" % (type(exc).__name__, exc)
    cal_fp0 = _rows_fingerprint(learner.cal_clean)
    gold_fp0 = _rows_fingerprint(learner.golden_canary)
    replay_val_fp0 = _rows_fingerprint(learner.replay_val)
    detail = {
        "set_sizes": {name: int(len(keys)) for name, keys in named},
        "pairwise_overlaps": overlaps,
        "replay_val_vs_replay_train": int(overlaps.get(
            "replay_train_vs_replay_val", -1)),
        "replay_val_vs_cal_clean": int(overlaps.get(
            "replay_val_vs_cal_clean", -1)),
        "replay_val_vs_golden_canary": int(overlaps.get(
            "replay_val_vs_golden_canary", -1)),
        "seed_hygiene_assert_ok": bool(seed_hygiene_ok),
        "seed_hygiene_error": seed_hygiene_error,
        "cal_clean_fingerprint_before": cal_fp0,
        "golden_fingerprint_before": gold_fp0,
    }
    clean_wave = _rows([(30, b[0], b[1], b[2], 0, "benign_normal"),
                        (30, a[0], a[1], a[2], 1, "http_flood")],
                       "cleanwave")
    replay_before_clean = int(len(learner.replay_train["y"]))
    r1 = learner.update_wave(clean_wave, mode="guarded")
    replay_after_clean = int(len(learner.replay_train["y"]))
    detail["clean_wave"] = {
        "decision": str(r1.get("decision")),
        "golden_fpr": float(r1.get("golden_fpr")),
        "golden_chaos_fpr": float(r1.get("golden_chaos_fpr")),
        "replay_val_recall": r1.get("replay_val_recall"),
        "failed_guards": [str(v) for v in r1.get("failed_guards") or []],
        "used_indices_len": int(len(r1.get("used_indices") or [])),
        "new_rows_used": int(r1.get("new_rows_used")),
        "replay_rows_before": replay_before_clean,
        "replay_rows_after": replay_after_clean,
        "merged_rows": int(replay_after_clean - replay_before_clean),
        "calibration_source": str(r1.get("calibration_source")),
    }
    clean_ok = bool(r1.get("decision") == "ACCEPT"
                    and float(r1.get("golden_fpr")) <= 0.05
                    and float(r1.get("replay_val_recall") or 0.0) >= 0.75
                    and len(r1.get("used_indices") or []) == int(
                        r1.get("new_rows_used"))
                    and (replay_after_clean - replay_before_clean)
                    == len(r1.get("used_indices") or [])
                    and r1.get("calibration_source") == "cal_clean")
    incumbent = learner.active_trainer
    eval_dict = learner.evaluate(incumbent) if incumbent is not None else {}
    rows_eval = (learner.evaluate_rows(incumbent, learner.golden_canary)
                 if incumbent is not None else {})
    detail["evaluate_smoke"] = {
        "golden_fpr": (float(eval_dict.get("golden_fpr"))
                       if eval_dict else None),
        "replay_recall": (float(eval_dict.get("replay_recall"))
                          if eval_dict else None),
        "replay_recall_source": str(eval_dict.get(
            "replay_recall_source")),
        "evaluate_rows_golden_fpr": (float(rows_eval.get("fpr"))
                                     if rows_eval else None),
    }
    eval_ok = bool(incumbent is not None
                   and eval_dict.get("replay_recall_source")
                   == "replay_val_heldout"
                   and float(eval_dict.get("golden_fpr", 1.0)) <= 0.05
                   and float(rows_eval.get("fpr", 1.0)) <= 0.05)
    replay_fp_before_poison = _rows_fingerprint(learner.replay_train)
    replay_len_before_poison = int(len(learner.replay_train["y"]))
    poison_wave = _rows([(120, g[0], g[1], g[2], 1, "http_flood")],
                        "poison")
    r2 = learner.update_wave(poison_wave, mode="guarded")
    used2 = [int(v) for v in r2.get("used_indices") or []]
    detail["poison_wave"] = {
        "decision": str(r2.get("decision")),
        "golden_fpr": float(r2.get("golden_fpr")),
        "golden_worst_subgroup_fpr": float(
            r2.get("golden_worst_subgroup_fpr")),
        "replay_val_recall": r2.get("replay_val_recall"),
        "failed_guards": [str(v) for v in r2.get("failed_guards") or []],
        "used_indices_len": int(len(used2)),
        "new_rows_used": int(r2.get("new_rows_used")),
        "used_indices_in_range": bool(
            all(0 <= v < 120 for v in used2)
            and len(set(used2)) == len(used2)),
        "promoted": bool(r2.get("promoted")),
    }
    poison_ok = bool(r2.get("decision") == "REJECT_ROLLBACK"
                     and r2.get("decision") != "ACCEPT"
                     and float(r2.get("golden_fpr")) > 0.05
                     and "golden_fpr" in [str(v) for v in
                                          r2.get("failed_guards") or []]
                     and learner.active_trainer is incumbent
                     and not bool(r2.get("promoted"))
                     and len(used2) == int(r2.get("new_rows_used"))
                     and len(used2) > 0
                     and all(0 <= v < 120 for v in used2)
                     and _rows_fingerprint(learner.replay_train)
                     == replay_fp_before_poison
                     and int(len(learner.replay_train["y"]))
                     == replay_len_before_poison)
    cal_fp1 = _rows_fingerprint(learner.cal_clean)
    gold_fp1 = _rows_fingerprint(learner.golden_canary)
    val_fp1 = _rows_fingerprint(learner.replay_val)
    immutable_verified = False
    immutable_error = None
    try:
        immutable_verified = bool(learner._verify_immutable_sets())
    except Exception as exc:
        immutable_error = "%s: %s" % (type(exc).__name__, exc)
    detail["cal_clean_fingerprint_after"] = cal_fp1
    detail["golden_fingerprint_after"] = gold_fp1
    detail["cal_clean_len"] = int(len(learner.cal_clean["y"]))
    detail["golden_len"] = int(len(learner.golden_canary["y"]))
    detail["immutable_verified"] = bool(immutable_verified)
    detail["immutable_error"] = immutable_error
    immutable_ok = bool(cal_fp1 == cal_fp0 and gold_fp1 == gold_fp0
                        and val_fp1 == replay_val_fp0
                        and immutable_verified)
    learner2 = _make_learner()
    unguarded_wave = _rows(
        [(10, b[0], b[1], b[2], 0, "benign_normal"),
         (10, a[0], a[1], a[2], 1, "http_flood")], "unguarded")
    r3 = learner2.update_wave(unguarded_wave, mode="unguarded")
    detail["unguarded_smoke"] = {
        "decision": str(r3.get("decision")),
        "guards_checked": bool(r3.get("guards_checked")),
        "calibration_source": str(r3.get("calibration_source")),
        "used_indices_len": int(len(r3.get("used_indices") or [])),
        "new_rows_used": int(r3.get("new_rows_used")),
    }
    unguarded_ok = bool(r3.get("decision") == "ACCEPT"
                        and r3.get("guards_checked") is False
                        and str(r3.get("calibration_source")).startswith(
                            "replay_train_plus_new_used")
                        and len(r3.get("used_indices") or []) == 20
                        and int(r3.get("new_rows_used")) == 20)
    detail["pass"] = bool(disjoint_ok and seed_hygiene_ok and clean_ok
                          and eval_ok and poison_ok and immutable_ok
                          and unguarded_ok)
    return detail


class _FakeClock:
    def __init__(self, start=1000.0):
        self.now = float(start)

    def __call__(self):
        return float(self.now)

    def sleep(self, dt):
        self.now += float(dt)


class _SeqForensic:
    def __init__(self, snapshots):
        self._snapshots = list(snapshots)
        self._idx = 0
        self.calls = 0

    def window_deltas(self):
        self.calls += 1
        if not self._snapshots:
            return {"http_200_count": 0, "http_408_499_count": 0,
                    "http_5xx_count": 0}
        snap = self._snapshots[min(self._idx, len(self._snapshots) - 1)]
        self._idx += 1
        return dict(snap)


def _seq_stats(values):
    it = {"idx": 0}

    def _fn():
        v = values[min(it["idx"], len(values) - 1)]
        it["idx"] += 1
        return {"active_teardown_rst_injected": int(v),
                "soft_rl_throttled": 0, "rx_pkts": 0}
    return _fn


def _circuit_breaker_unit():
    pure = {}

    def _pure(name, metrics, expect_trip, substr):
        trip, reason = cb.evaluate(metrics)
        if substr is not None:
            ok = bool(bool(trip) == bool(expect_trip) and reason
                      and substr in str(reason))
        else:
            ok = bool(bool(trip) == bool(expect_trip) and reason is None)
        pure[name] = {"trip": bool(trip), "reason": reason,
                      "expect_trip": bool(expect_trip), "pass": bool(ok)}

    _pure("rst_surge_no_408",
          {"rst_per_sec": 50.0, "http_408_499": 0, "http_200": 100,
           "http_5xx": 0, "probe": 1.0}, True, "RST")
    _pure("probe_drop_no_surge",
          {"rst_per_sec": 0.0, "http_408_499": 0, "http_200": 10,
           "http_5xx": 0, "probe": 0.5}, True, "PROBE")
    _pure("probe_drop_with_surge_no_trip",
          {"rst_per_sec": 0.0, "http_408_499": 5, "http_200": 90,
           "http_5xx": 0, "probe": 0.5}, False, None)
    _pure("rst_with_surge_no_trip",
          {"rst_per_sec": 50.0, "http_408_499": 10, "http_200": 100,
           "http_5xx": 0, "probe": 0.95}, False, None)
    _pure("err_rate_5xx_trip",
          {"rst_per_sec": 0.0, "http_408_499": 0, "http_200": 10,
           "http_5xx": 10}, True, "ERROR RATE")
    clock = _FakeClock()
    rollback_calls = []

    def _rollback(bank):
        rollback_calls.append(int(bank))
        return {"active_bank_idx": int(bank), "new_bank": int(bank),
                "flipped": True}

    forensic_trip = _SeqForensic([
        {"http_200_count": 0, "http_408_499_count": 0,
         "http_5xx_count": 0},
        {"http_200_count": 200, "http_408_499_count": 0,
         "http_5xx_count": 0},
        {"http_200_count": 400, "http_408_499_count": 0,
         "http_5xx_count": 0},
    ])
    breaker = cb.RuntimeCircuitBreaker(
        pin_dir="/nonexistent/og_b5_fake_pin", iface="ogb5fake0",
        safe_bank=0, candidate_bank=1,
        stats_fn=_seq_stats([0, 100, 200, 300]),
        forensic=forensic_trip, health_fn=lambda: 1.0,
        poll_s=1.0, burn_in_s=10.0, rollback_fn=_rollback,
        clock=clock, sleep=clock.sleep)
    trip_res = breaker.run_burn_in(10.0)
    trip_ok = bool(trip_res.get("tripped") is True
                   and bool(trip_res.get("rollback_verified"))
                   and rollback_calls == [0]
                   and float(trip_res.get("trip_detected_ms") or 0.0) > 0.0
                   and "RST" in str(trip_res.get("trip_reason"))
                   and int(len(trip_res.get("polls") or [])) >= 2)
    clock2 = _FakeClock()
    rollback_calls2 = []

    def _rollback2(bank):
        rollback_calls2.append(int(bank))
        return {"active_bank_idx": int(bank), "new_bank": int(bank),
                "flipped": True}

    forensic_clean = _SeqForensic([
        {"http_200_count": 0, "http_408_499_count": 0,
         "http_5xx_count": 0},
        {"http_200_count": 200, "http_408_499_count": 0,
         "http_5xx_count": 0},
        {"http_200_count": 400, "http_408_499_count": 0,
         "http_5xx_count": 0},
        {"http_200_count": 600, "http_408_499_count": 0,
         "http_5xx_count": 0},
    ])
    breaker2 = cb.RuntimeCircuitBreaker(
        pin_dir="/nonexistent/og_b5_fake_pin", iface="ogb5fake0",
        safe_bank=0, candidate_bank=1,
        stats_fn=_seq_stats([0, 0, 0, 0]),
        forensic=forensic_clean, health_fn=lambda: 1.0,
        poll_s=1.0, burn_in_s=3.0, rollback_fn=_rollback2,
        clock=clock2, sleep=clock2.sleep)
    clean_res = breaker2.run_burn_in(3.0)
    clean_ok = bool(clean_res.get("tripped") is False
                    and rollback_calls2 == []
                    and int(len(clean_res.get("polls") or [])) >= 2)
    _pure("err_rate_reset_trip_pure",
          {"rst_per_sec": 1.0, "http_408_499": 0, "http_200": 17,
           "http_5xx": 0, "err_rate": 1.0 / 17.0}, True, "ERROR RATE")
    clock3 = _FakeClock()
    fb_calls = []

    def _fb_rollback(bank):
        fb_calls.append(int(bank))
        return {"bank": int(bank), "via": "og-set-config", "rc": 0}

    def _bad_rollback(bank):
        raise RuntimeError("flip-bank exploded")

    forensic_err = _SeqForensic([
        {"http_200_count": 0, "http_408_499_count": 0, "http_5xx_count": 0},
        {"http_200_count": 17, "http_408_499_count": 0, "http_5xx_count": 0},
        {"http_200_count": 34, "http_408_499_count": 0, "http_5xx_count": 0},
    ])
    breaker3 = cb.RuntimeCircuitBreaker(
        pin_dir="/nonexistent/og_b5_fake_pin", iface="ogb5fake0",
        safe_bank=0, candidate_bank=1,
        stats_fn=_seq_stats([0, 1, 2, 3]),
        forensic=forensic_err, health_fn=lambda: 1.0,
        poll_s=1.0, burn_in_s=5.0, rollback_fn=_bad_rollback,
        rollback_fallback_fn=_fb_rollback,
        clock=clock3, sleep=clock3.sleep)
    err_res = breaker3.run_burn_in(5.0)
    err_ok = bool(err_res.get("tripped") is True
                  and "ERROR RATE" in str(err_res.get("trip_reason"))
                  and bool(err_res.get("rollback_verified"))
                  and bool(err_res.get("rollback_fallback_used"))
                  and fb_calls == [0])
    pure_ok = bool(all(bool(v.get("pass")) for v in pure.values()))
    return {"pure_evaluate": pure,
            "burn_in_trip": {
                "tripped": bool(trip_res.get("tripped")),
                "trip_reason": str(trip_res.get("trip_reason")),
                "trip_detected_ms": float(
                    trip_res.get("trip_detected_ms") or 0.0),
                "rollback_verified": bool(
                    trip_res.get("rollback_verified")),
                "rollback_calls": [int(v) for v in rollback_calls],
                "polls": int(len(trip_res.get("polls") or [])),
                "pass": bool(trip_ok)},
            "burn_in_clean": {
                "tripped": bool(clean_res.get("tripped")),
                "duration_s": float(clean_res.get("duration_s") or 0.0),
                "rollback_calls": [int(v) for v in rollback_calls2],
                "polls": int(len(clean_res.get("polls") or [])),
                "pass": bool(clean_ok)},
            "err_rate_reset_trip": {
                "tripped": bool(err_res.get("tripped")),
                "trip_reason": str(err_res.get("trip_reason")),
                "rollback_verified": bool(err_res.get("rollback_verified")),
                "rollback_fallback_used": bool(err_res.get("rollback_fallback_used")),
                "fallback_calls": [int(v) for v in fb_calls],
                "pass": bool(err_ok)},
            "pass": bool(pure_ok and trip_ok and clean_ok and err_ok)}


def _affinity_unit():
    learner_src = LEARNER_PATH.read_text(encoding="utf-8")
    source_checks = {
        "child_pid_recorded": bool("child_pid" in learner_src
                                   and "os.getpid()" in learner_src),
        "child_cpu_affinity_recorded": bool(
            "child_cpu_affinity" in learner_src),
        "sched_getaffinity_used": bool(
            "sched_getaffinity" in learner_src),
    }
    taskset_path = shutil.which("taskset")
    has_sched = bool(hasattr(os, "sched_getaffinity"))
    real_taskset = bool(taskset_path and has_sched)
    b = CLUSTER_BENIGN
    a = CLUSTER_ATTACK
    g = CLUSTER_GOLDEN
    replay_rows = _rows([(30, b[0], b[1], b[2], 0, "benign_normal"),
                         (30, a[0], a[1], a[2], 1, "http_flood")],
                        "afftrain")
    pool_rows = _rows([(10, b[0], b[1], b[2], 0, "benign_normal"),
                       (10, a[0], a[1], a[2], 1, "http_flood")],
                      "affpool")
    golden_rows = _rows([(20, g[0], g[1], g[2], 0, "benign_normal")],
                        "affgold")
    info = {"taskset_path": str(taskset_path) if taskset_path else None,
            "has_sched_getaffinity": bool(has_sched),
            "affinity_source_only": bool(not real_taskset),
            "source_checks": source_checks}
    with tempfile.TemporaryDirectory(prefix="og_b5_affinity_") as tmp:
        tmpd = Path(tmp)
        pool_csv = tmpd / "pool.csv"
        golden_csv = tmpd / "golden.csv"
        replay_csv = tmpd / "replay.csv"

        def _write(path, rows):
            cl.write_rows_csv(str(path), rows["X"], rows["y"],
                              rows["families"], rows["expert_ids"],
                              rows["flow_keys"])

        _write(pool_csv, pool_rows)
        _write(golden_csv, golden_rows)
        _write(replay_csv, replay_rows)
        base_cmd = [sys.executable, str(LEARNER_PATH), "retrain",
                    "--pool-csv", str(pool_csv),
                    "--golden-csv", str(golden_csv),
                    "--replay-csv", str(replay_csv),
                    "--mode", "guarded", "--seed", "42",
                    "--out-dir", str(tmpd / "out")]
        if real_taskset:
            cmd = [str(taskset_path), "-c", "0"] + base_cmd
            info["affinity_check"] = "taskset_real_child_affinity_eq_0"
        else:
            cmd = list(base_cmd)
            info["affinity_check"] = (
                "skipped_no_taskset_on_host_source_and_cli_logic")
        info["cmd_head"] = cmd[:4]
        started = time.time()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=600)
        except Exception as exc:
            info["pass"] = False
            info["error"] = "%s: %s" % (type(exc).__name__, exc)
            return info
        info["elapsed_seconds"] = float(time.time() - started)
        info["rc"] = int(proc.returncode)
        info["stderr_tail"] = (proc.stderr or "")[-2000:]
        report = {}
        parsed_ok = False
        try:
            lines = [ln for ln in (proc.stdout or "").splitlines()
                     if ln.strip()]
            report = json.loads(lines[-1]) if lines else {}
            parsed_ok = isinstance(report, dict) and bool(lines)
        except Exception as exc:
            info["parse_error"] = "%s: %s" % (type(exc).__name__, exc)
        child_pid = report.get("child_pid")
        child_aff = report.get("child_cpu_affinity")
        info["child_pid"] = child_pid
        info["child_cpu_affinity"] = child_aff
        info["learner_decision"] = str(report.get("decision"))
        if real_taskset:
            logic_ok = bool(parsed_ok and int(proc.returncode) == 0
                            and isinstance(child_pid, int)
                            and int(child_pid) > 0
                            and child_aff == [0]
                            and all(source_checks.values()))
        else:
            logic_ok = bool(parsed_ok and int(proc.returncode) == 0
                            and isinstance(child_pid, int)
                            and int(child_pid) > 0
                            and isinstance(child_aff, list)
                            and all(source_checks.values()))
        def _run_affine(extra, outname):
            cmd2 = (([str(taskset_path)] + list(extra)) if (extra and real_taskset) else []) + [sys.executable, str(LEARNER_PATH), "retrain", "--pool-csv", str(pool_csv), "--golden-csv", str(golden_csv), "--replay-csv", str(replay_csv), "--mode", "guarded", "--seed", "42", "--out-dir", str(tmpd / outname)]
            try:
                p2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=600)
                lines2 = [ln for ln in (p2.stdout or "").splitlines() if ln.strip()]
                rep2 = json.loads(lines2[-1]) if lines2 else {}
                return {"rc": int(p2.returncode), "child_cpu_affinity": rep2.get("child_cpu_affinity"), "child_pid": rep2.get("child_pid")}
            except Exception as exc:
                return {"error": "%s: %s" % (type(exc).__name__, exc)}
        aff1215 = _run_affine(["-c", "12-15"], "out1215") if real_taskset else None
        if aff1215 is not None:
            aff1215["pass"] = bool(aff1215.get("child_cpu_affinity") == [12, 13, 14, 15])
        aff_def = _run_affine([], "outdef")
        if has_sched:
            aff_def["pass"] = bool(aff_def.get("child_cpu_affinity") == sorted(os.sched_getaffinity(0)))
        else:
            aff_def["pass"] = bool(isinstance(aff_def.get("child_cpu_affinity"), list))
        info["affinity_12_15"] = aff1215
        info["affinity_default"] = aff_def
        logic_ok = bool(logic_ok and (aff1215 is None or aff1215.get("pass")) and aff_def.get("pass"))
        info["pass"] = bool(logic_ok)
        return info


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


def _regression_7d1_unit():
    c_og_eval = _resolve_binary("c_og_eval")
    c_tree_eval = _resolve_binary("c_tree_eval")
    info = {"c_og_eval": str(c_og_eval),
            "c_og_eval_exists": bool(c_og_eval.is_file()),
            "c_tree_eval": str(c_tree_eval),
            "c_tree_eval_exists": bool(c_tree_eval.is_file()),
            "test_7d1": str(TEST_7D1),
            "test_7d1_exists": bool(TEST_7D1.is_file())}
    if not c_og_eval.is_file():
        info["pass"] = False
        info["error"] = ("binary missing at %s (primary builds "
                         "data_plane/c_og_eval first)" % c_og_eval)
        return info
    if not c_tree_eval.is_file():
        info["pass"] = False
        info["error"] = ("binary missing at %s (primary builds "
                         "data_plane/c_tree_eval first)" % c_tree_eval)
        return info
    if not TEST_7D1.is_file():
        info["pass"] = False
        info["error"] = "test_phase7d1_align.py missing at %s" % TEST_7D1
        return info
    started = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, str(TEST_7D1), "--mode", "unit"],
            capture_output=True, text=True, timeout=1800)
    except Exception as exc:
        info["pass"] = False
        info["error"] = "%s: %s" % (type(exc).__name__, exc)
        return info
    info["elapsed_seconds"] = float(time.time() - started)
    info["rc"] = int(proc.returncode)
    info["stderr_tail"] = (proc.stderr or "")[-2000:]
    sub_pass = {}
    parsed_ok = False
    try:
        lines = [ln for ln in (proc.stdout or "").splitlines()
                 if ln.strip()]
        payload = json.loads(lines[-1]) if lines else {}
        sub = payload.get("unit") or {}
        parsed_ok = bool(sub.get("pass"))
        for k, v in sub.items():
            if k == "pass":
                continue
            if isinstance(v, dict):
                sub_pass[str(k)] = bool(v.get("pass"))
    except Exception as exc:
        info["parse_error"] = "%s: %s" % (type(exc).__name__, exc)
        info["stdout_tail"] = (proc.stdout or "")[-2000:]
    info["sub_pass"] = sub_pass
    info["parsed_unit_pass"] = bool(parsed_ok)
    info["pass"] = bool(int(proc.returncode) == 0 and parsed_ok)
    return info


def run_unit():
    unit = {}

    def _try(key, fn):
        try:
            unit[key] = fn()
        except Exception as exc:
            unit[key] = {"pass": False,
                         "error": "%s: %s" % (type(exc).__name__, exc)}

    _try("forensic_tailer", _forensic_tailer_unit)
    _try("outcome_oracle", _outcome_oracle_unit)
    _try("continual_hygiene", _continual_hygiene_unit)
    _try("circuit_breaker", _circuit_breaker_unit)
    _try("affinity", _affinity_unit)
    _try("regression_7d1", _regression_7d1_unit)
    keys = ["forensic_tailer", "outcome_oracle", "continual_hygiene",
            "circuit_breaker", "affinity", "regression_7d1"]
    unit["pass"] = bool(all(bool(unit[k].get("pass")) for k in keys))
    return unit


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phase 7D-2 RQ3 tests (forensic tailer, outcome "
                    "oracle, continual-learner hygiene, circuit "
                    "breaker, CLI affinity, 7D-1 regression)")
    parser.add_argument("--mode", choices=["unit"], default="unit")
    args = parser.parse_args(argv)
    out = {"unit": run_unit()}
    print(json.dumps(out, sort_keys=True), flush=True)
    return 0 if out["unit"]["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
