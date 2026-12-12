#!/usr/bin/env python3
"""Phase 5 continual unit tests + Python-vs-C parity gate.

Unit: OutcomeOracle gating/noise on synthetic victim telemetry,
guarded replay retention with immutable golden, canary rejection of
poisoned waves vs unguarded promotion, Tier-1 ingress-only export.
Parity mirrors test_phase45b_trainer.py for wave0_bidir, optional
wave1_promoted, and vanilla.csv if present.  Synthetic rows are
separable on mean_pkt_len (feat 2: benign 100, attack 900; feat0=10
passes evaluate()'s pkt gate; unique flow keys).  Golden benign and
poisoned rows carry feat9=1, replay rows feat9=0, so poison training
isolates golden-like rows into an attack leaf the canary rejects,
while the clean wave splits on feat 2 only.
"""
import argparse
import csv
import json
import random
import subprocess
import sys
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parent))
import baselines  # noqa: E402
import continual_learner as cl  # noqa: E402
import ortho_trainer as ot  # noqa: E402
import victim_telemetry as vt  # noqa: E402
REPO = Path(__file__).resolve().parents[1]
ERR_IP, OK_IP, UNKNOWN_IP = "10.10.2.10", "10.10.2.11", "10.10.2.99"


def _telemetry(c2_stats=None):
    entries = [{"src_ip": ERR_IP, "src_port": 51000, "status": 408, "path": "/"},
               {"src_ip": OK_IP, "src_port": 51001, "status": 200, "path": "/"}]
    return {"netns": "og_vic", "nginx_status": {"active": 5, "reading": 1, "writing": 2, "waiting": 3},
            "access": {"entries": entries, "tuples": list(entries),
                       "by_status": {"200": 1, "408": 1, "499": 0, "5xx": 0, "other": 0, "total": 2}},
            "error_log": {"lines": 2, "timeout_lines": 1},
            "sockets": {"count": 0, "estab": 0, "syn_recv": 0, "close_wait": 0, "entries_sample": []},
            "c2_stats": {"valid": 3} if c2_stats is None else c2_stats, "collected_at": 0.0}


def _event(src_ip, dst_port, src_port=52000):
    return {"src_ip": src_ip, "dst_ip": "10.10.2.2", "src_port": int(src_port),
            "dst_port": int(dst_port), "proto": 6, "features": [0] * 18}


def _unit_oracle_gating():
    telemetry = _telemetry()
    events = [_event(ERR_IP, 8080, 52001), _event(OK_IP, 8080, 52002),
              _event(UNKNOWN_IP, 12345, 52003), _event(UNKNOWN_IP, 8080, 52004),
              _event(ERR_IP, 9443, 52005)]  # (a) 408-tuple (b) 200-tuple (c) ambiguous x2 (d) C2
    labels = vt.OutcomeOracle.label_events(events, telemetry)["labels"]
    ungated = vt.OutcomeOracle.label_events(events[2:4], telemetry, confidence_gating=False)["labels"]
    def _sub(i, want_label, want_conf):
        lab = labels[i]
        return {"label": lab["label"], "confidence": float(lab["confidence"]), "reason": lab["reason"],
                "pass": bool(lab["label"] == want_label and float(lab["confidence"]) >= want_conf)}
    sub_a, sub_b, sub_d = _sub(0, 1, 0.85), _sub(1, 0, 0.85), _sub(4, 1, 0.85)
    sub_c = {"gated_labels": [x["label"] for x in labels[2:4]],
             "ungated_labels": [x["label"] for x in ungated],
             "ungated_reasons": [x["reason"] for x in ungated],
             "pass": bool(labels[2]["label"] == labels[3]["label"] == "ABSTAIN"
                          and all(type(x["label"]) is int and x["label"] == 0 for x in ungated))}
    evidence = {"err_tuple_8080": sub_a, "ok_tuple_8080": sub_b, "ambiguous": sub_c, "c2_9443_valid": sub_d}
    evidence["pass"] = bool(sub_a["pass"] and sub_b["pass"] and sub_c["pass"] and sub_d["pass"])
    return evidence


def _unit_oracle_noise_eta():
    telemetry = _telemetry(c2_stats={"valid": 0})
    events = [_event(OK_IP, 8080, 53000 + i) for i in range(200)]  # all benign-rule accepted
    base = vt.OutcomeOracle.label_events(events, telemetry, noise_eta=0.0, rng=random.Random(123))["labels"]
    accepted = [lab for lab in base if lab["label"] != "ABSTAIN"]
    replicate, expected = random.Random(7), 0  # one draw per accepted label, in order
    for _lab in accepted:
        if replicate.random() < 0.2:
            expected += 1
    noisy = vt.OutcomeOracle.label_events(events, telemetry, noise_eta=0.2, rng=random.Random(7))
    eta0 = vt.OutcomeOracle.label_events(events, telemetry, noise_eta=0.0, rng=random.Random(7))
    flips, fraction = int(noisy["noise_flips"]), 0.0
    if accepted:
        fraction = flips / len(accepted)
    ok = bool(len(accepted) == 200 and all(x["label"] == 0 for x in base)
              and flips == expected and flips > 0 and 0.05 <= fraction <= 0.4
              and int(eta0["noise_flips"]) == 0 and all(x["label"] == 0 for x in eta0["labels"]))
    return {"accepted": int(len(accepted)), "expected_flips": int(expected), "noise_flips": flips,
            "flip_fraction": float(fraction), "eta0_flips": int(eta0["noise_flips"]), "pass": ok}


def _synth_rows(specs, base_port):
    X_rows, y, families, flow_keys, seq = [], [], [], [], 0
    for count, mean_len, marker, label, family in specs:  # (n, feat2, feat9, y, family)
        for _ in range(int(count)):
            row = np.zeros((18,), dtype=np.int64)
            row[0], row[2], row[9] = 10, int(mean_len), int(marker)
            X_rows.append(row)
            y.append(int(label))
            families.append(str(family))
            flow_keys.append(("10.10.9.%d" % (seq % 250 + 1), int(base_port) + seq, "10.10.2.2", 8080, 6))
            seq += 1
    X = np.vstack(X_rows) if X_rows else np.zeros((0, 18), dtype=np.int64)
    return {"X": X.astype(np.int64, copy=False), "y": np.asarray(y, dtype=np.int64), "families": families,
            "expert_ids": np.zeros((len(y),), dtype=np.int64), "flow_keys": flow_keys}

_GOLDEN = [(40, 100, 1, 0, "benign_normal"), (40, 100, 1, 0, "benign_chaos")]
_REPLAY = [(100, 100, 0, 0, "benign_normal"), (100, 900, 0, 1, "http_flood")]
_CLEAN = [(60, 900, 0, 1, "http_flood")]
_POISONED = [(600, 100, 1, 1, "http_flood")]  # golden-benign features, labeled attack


def _snapshot(learner):
    return (learner.golden["X"].copy(), learner.golden["y"].copy(), list(learner.golden["families"]))


def _unchanged(learner, snap):
    return bool(np.array_equal(np.asarray(learner.golden["X"]), snap[0])
                and np.array_equal(np.asarray(learner.golden["y"]), snap[1])
                and list(learner.golden["families"]) == snap[2])


def _tier1_count(trainer):
    return 0 if trainer is None else int(len(getattr(trainer, "tier1_nodes", []) or []))


def _unit_replay_retention():
    learner = cl.ContinualLearner(_synth_rows(_GOLDEN, 40000), _synth_rows(_REPLAY, 41000))
    snap, before = _snapshot(learner), int(len(learner.replay["y"]))
    report = learner.update_wave(_synth_rows(_CLEAN, 42000), mode="guarded")
    after, golden_ok = int(len(learner.replay["y"])), _unchanged(learner, snap)
    ok = bool(report["decision"] == "ACCEPT" and report["promoted"] and golden_ok
              and after > before and after <= cl.REPLAY_CAP
              and int(report["replay_rows_after"]) == after and learner.active_trainer is not None)
    return {"decision": report["decision"],
            "promoted": bool(report["promoted"]),
            "golden_unchanged": golden_ok,
            "golden_rows": int(len(snap[1])),
            "replay_rows_before": before,
            "replay_rows_after": after,
            "replay_cap": int(cl.REPLAY_CAP),
            "new_rows_used": int(report["new_rows_used"]),
            "train_rows": int(report["train_rows"]),
            "golden_normal_fpr": float(report["golden_normal_fpr"]),
            "golden_chaos_fpr": float(report["golden_chaos_fpr"]),
            "replay_recall": float(report["replay_recall"]),
            "failed_guards": list(report["failed_guards"]),
            "active_present": learner.active_trainer is not None,
            "pass": ok}, learner


def _unit_canary_rejects_poisoned():
    learner = cl.ContinualLearner(_synth_rows(_GOLDEN, 40000), _synth_rows(_REPLAY, 41000))
    snap, before = _snapshot(learner), int(len(learner.replay["y"]))
    active_before, nodes_before = learner.active_trainer, _tier1_count(learner.active_trainer)
    report = learner.update_wave(_synth_rows(_POISONED, 43000), mode="guarded")
    active_after, golden_ok = learner.active_trainer, _unchanged(learner, snap)
    unchanged = bool((active_before is None and active_after is None) or
                     (active_before is not None and active_after is active_before))
    ok = bool(report["decision"] == "REJECT_ROLLBACK" and not report["promoted"] and report["failed_guards"]
              and unchanged and golden_ok and int(len(learner.replay["y"])) == before)
    return {"decision": report["decision"],
            "promoted": bool(report["promoted"]),
            "failed_guards": list(report["failed_guards"]),
            "golden_normal_fpr": float(report["golden_normal_fpr"]),
            "golden_chaos_fpr": float(report["golden_chaos_fpr"]),
            "replay_recall": float(report["replay_recall"]),
            "new_rows_used": int(report["new_rows_used"]),
            "train_rows": int(report["train_rows"]),
            "active_tier1_nodes_before": nodes_before,
            "active_tier1_nodes_after": _tier1_count(active_after),
            "active_unchanged": unchanged,
            "golden_unchanged": golden_ok,
            "replay_rows_before": before,
            "replay_rows_after": int(len(learner.replay["y"])),
            "pass": ok}


def _unit_unguarded_promotes_poisoned(guarded_decision):
    learner = cl.ContinualLearner(_synth_rows(_GOLDEN, 40000), _synth_rows(_REPLAY, 41000))
    snap = _snapshot(learner)
    report = learner.update_wave(_synth_rows(_POISONED, 43000), mode="unguarded")
    golden_ok = _unchanged(learner, snap)
    ok = bool(report["decision"] == "ACCEPT" and report["promoted"] and report["guards_checked"] is False
              and learner.active_trainer is not None and golden_ok)
    return {"decision": report["decision"],
            "promoted": bool(report["promoted"]),
            "guards_checked": bool(report["guards_checked"]),
            "guarded_same_rows_decision": guarded_decision,
            "golden_normal_fpr": float(report["golden_normal_fpr"]),
            "golden_chaos_fpr": float(report["golden_chaos_fpr"]),
            "replay_recall": float(report["replay_recall"]),
            "new_rows_used": int(report["new_rows_used"]),
            "train_rows": int(report["train_rows"]),
            "replay_rows_after": int(report["replay_rows_after"]),
            "golden_unchanged": golden_ok,
            "active_present": learner.active_trainer is not None,
            "pass": ok}


def _unit_tier1_ingress_only(learner):
    trainer = None if learner is None else learner.active_trainer
    if trainer is None:
        return {"pass": False, "reason": "no active trainer from the accepted wave"}
    allowed = getattr(getattr(trainer, "tier1_tree", None), "allowed_features", None)
    allowed_list = [] if allowed is None else [int(v) for v in list(allowed)]
    internal = [int(nd["feature_id"]) for nd in trainer.tier1_nodes if not int(nd["is_leaf"])]
    return {"allowed_features": allowed_list, "internal_features": internal,
            "tier1_nodes": int(len(trainer.tier1_nodes)),
            "pass": bool(allowed_list == list(range(15)) and all(f < 15 for f in internal))}


def run_unit():
    unit, clean_learner = {}, None
    def _try(key, fn, *args):
        try:
            unit[key] = fn(*args)
        except Exception as exc:
            unit[key] = {"pass": False, "error": str(exc)}
    _try("oracle_gating", _unit_oracle_gating)
    _try("oracle_noise_eta", _unit_oracle_noise_eta)
    try:
        unit["replay_retention_and_golden_immutable"], clean_learner = _unit_replay_retention()
    except Exception as exc:
        unit["replay_retention_and_golden_immutable"] = {"pass": False, "error": str(exc)}
    _try("canary_rejects_poisoned", _unit_canary_rejects_poisoned)
    _try("unguarded_promotes_poisoned", _unit_unguarded_promotes_poisoned,
         unit.get("canary_rejects_poisoned", {}).get("decision"))
    _try("tier1_ingress_only_exported", _unit_tier1_ingress_only, clean_learner)
    keys = ["oracle_gating", "oracle_noise_eta", "replay_retention_and_golden_immutable",
            "canary_rejects_poisoned", "unguarded_promotes_poisoned", "tier1_ingress_only_exported"]
    unit["pass"] = bool(all(bool(unit[k].get("pass")) for k in keys))
    return unit


def _read_csv_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _run_bin(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300)


def _load_json_dict(path):
    if not Path(path).is_file():
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            loaded = json.load(fh)
    except Exception:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _calibration_values(calibration):
    cfg = calibration.get("bidir") if isinstance(calibration, dict) else None
    cfg = cfg if isinstance(cfg, dict) else {}
    def _as_int(name, default):
        try:
            return default if cfg.get(name) is None else int(cfg.get(name))
        except Exception:
            return default
    min_pkts = cfg.get("min_pkts_to_eval")
    return (_as_int("sticky_weight_x10", 20), _as_int("tier2_vote_threshold", 0),
            None if min_pkts is None else _as_int("min_pkts_to_eval", 0))


def run_parity(model_dir, heldout18, workdir, c_bin, c_tree_bin):
    model_dir, workdir, result = Path(model_dir), Path(workdir), {}
    workdir.mkdir(parents=True, exist_ok=True)
    X18, rows, n, heldout_error = None, [], 0, None
    try:
        X18, _y, rows = ot.load_flows_csv(heldout18)
        n = int(len(rows))
    except Exception as exc:
        heldout_error = str(exc)
    cal_wave0 = _load_json_dict(model_dir / "calibration.json")
    cal_promoted = _load_json_dict(model_dir / "promoted_calibration.json")
    def og_parity(key, t1_name, t2_name, flows_csv, Xuse, calibration):
        sticky, threshold, min_pkts = _calibration_values(calibration)
        entry = {"rows": int(n), "c_rc": -1, "mismatches": -1,
                 "tier1_csv": t1_name, "tier2_csv": t2_name,
                 "sticky_weight_x10": int(sticky),
                 "tier2_threshold": int(threshold),
                 "min_pkts_to_eval": min_pkts}
        t1_path, t2_path = model_dir / t1_name, model_dir / t2_name
        missing = [nm for nm, p in ((t1_name, t1_path), (t2_name, t2_path)) if not p.is_file()]
        diag = None
        if heldout_error is not None:
            diag = "heldout18 load failed: %s" % heldout_error
        elif missing:
            diag = "model files absent: %s" % ",".join(missing)
        elif not Path(c_bin).is_file():
            diag = "c_og_eval absent: %s" % c_bin
        if diag is not None:
            entry["diagnostic"] = diag
            result[key] = entry
            return
        try:
            t1_nodes, t2_nodes = ot.load_tier1_nodes(str(t1_path)), ot.load_tier2_nodes(str(t2_path))
            out_csv = workdir / ("c_og_out_%s.csv" % key)
            res = _run_bin([str(c_bin), str(t1_path), str(t2_path), str(flows_csv), str(out_csv),
                            "--sticky-weight-x10", str(int(sticky)), "--tier2-threshold", str(int(threshold))])
            entry["c_rc"] = int(res.returncode)
            if res.returncode != 0:
                entry["c_stderr_tail"] = (res.stderr or "")[-1000:]
                result[key] = entry
                return
            c_rows = _read_csv_rows(str(out_csv))
            if n == 0 or len(c_rows) != n:
                entry["diagnostic"] = "row count mismatch n=%d c_rows=%d" % (n, len(c_rows))
                result[key] = entry
                return
            mism = 0
            for i in range(n):
                feat, expert = Xuse[i], int(rows[i].get("expert_id", 0) or 0)
                pt1 = ot.eval_tier1_nodes(t1_nodes, feat)
                soft = ot.eval_tier2_all(t2_nodes, feat, expert, int(sticky), int(threshold))
                crow = c_rows[i]
                if (int(crow["tier1_class"]) != int(pt1) or int(crow["tier2_class"]) != int(soft["is_attack"])
                        or int(crow["weighted_score"]) != int(soft["weighted_score"])
                        or int(crow["disagreement_flag"]) != int(soft["disagreement_flag"])):
                    mism += 1
            entry["mismatches"] = int(mism)
        except Exception as exc:
            entry.update({"mismatches": -1, "c_rc": -1, "diagnostic": str(exc)})
        result[key] = entry
    og_parity("wave0_bidir", "ortho_bidir_tier1.csv", "ortho_bidir_tier2.csv", heldout18, X18, cal_wave0)
    promoted_pair = (model_dir / "promoted_tier1.csv").is_file() and (model_dir / "promoted_tier2.csv").is_file()
    wave1_pair = (model_dir / "tier1_wave1.csv").is_file() and (model_dir / "tier2_wave1.csv").is_file()
    if promoted_pair:
        og_parity("wave1_promoted", "promoted_tier1.csv", "promoted_tier2.csv", heldout18, X18, cal_promoted)
    elif wave1_pair:
        cal_wave1 = cal_promoted if (model_dir / "promoted_calibration.json").is_file() else cal_wave0
        og_parity("wave1_promoted", "tier1_wave1.csv", "tier2_wave1.csv", heldout18, X18, cal_wave1)
    else:
        result["wave1_promoted"] = {"skipped": True, "reason": "promoted_tier1.csv/promoted_tier2.csv not present "
                                  "(tier1_wave1.csv/tier2_wave1.csv also considered)"}
    def vanilla_parity(key, model_csv):
        entry, model_path = {"rows": int(n), "c_rc": -1, "mismatches": -1}, model_dir / model_csv
        if heldout_error is not None:
            entry["diagnostic"] = "heldout18 load failed: %s" % heldout_error
            result[key] = entry
            return
        if not model_path.is_file():
            result[key] = {"skipped": True, "reason": "vanilla.csv not present"}
            return
        if not Path(c_tree_bin).is_file():
            entry["diagnostic"] = "c_tree_eval absent: %s" % c_tree_bin
            result[key] = entry
            return
        try:
            f12 = workdir / "heldout_flows12.csv"
            with open(f12, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh, lineterminator="\n")
                writer.writerow(baselines.FEATURES12)
                for r in rows:
                    writer.writerow([r[c] for c in baselines.FEATURES12])
            nodes = []
            with open(model_path, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    nodes.append({"feature_id": int(r["feature_id"]), "is_leaf": int(r["is_leaf"]),
                                  "leaf_class": int(r["leaf_class"]), "left_child": int(r["left_child"]),
                                  "right_child": int(r["right_child"]), "threshold": int(r["threshold"])})
            out_csv = workdir / ("c_tree_out_%s.csv" % key)
            res = _run_bin([str(c_tree_bin), str(model_path), str(f12), str(out_csv)])
            entry["c_rc"] = int(res.returncode)
            if res.returncode != 0:
                entry["c_stderr_tail"] = (res.stderr or "")[-1000:]
                result[key] = entry
                return
            c_rows = _read_csv_rows(str(out_csv))
            if n == 0 or len(c_rows) != n:
                entry["diagnostic"] = "row count mismatch n=%d c_rows=%d" % (n, len(c_rows))
                result[key] = entry
                return
            entry["mismatches"] = int(sum(1 for i in range(n)
                if int(c_rows[i]["pred_class"]) != int(baselines.eval_vanilla_nodes(nodes, X18[i, :12]))))
        except Exception as exc:
            entry.update({"mismatches": -1, "c_rc": -1, "diagnostic": str(exc)})
        result[key] = entry
    vanilla_parity("vanilla", "vanilla.csv")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["unit", "parity", "all"], default="all")
    parser.add_argument("--model-dir", default="models/phase5")
    parser.add_argument("--heldout18", default=None)
    parser.add_argument("--workdir", default="/tmp/og_phase5_parity")
    parser.add_argument("--c-bin", default=str(REPO / "data_plane" / "c_og_eval"))
    parser.add_argument("--c-tree-bin", default=str(REPO / "data_plane" / "c_tree_eval"))
    args = parser.parse_args(argv)
    heldout18 = args.heldout18 or str(Path(args.model_dir) / "heldout_flows18.csv")
    out, ok = {}, True
    if args.mode in ("unit", "all"):
        out["unit"] = run_unit()
        ok = ok and bool(out["unit"]["pass"])
    if args.mode in ("parity", "all"):
        out["parity"] = run_parity(args.model_dir, heldout18, args.workdir, args.c_bin, args.c_tree_bin)
        for entry in out["parity"].values():
            if not entry.get("skipped") and (entry.get("mismatches") != 0 or entry.get("c_rc") != 0):
                ok = False
    print(json.dumps(out, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())