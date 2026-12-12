#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 5 continual learner (guarded replay updates).

Golden set is immutable: it is copied at construction, fingerprinted,
and never written by an update wave (fingerprint re-asserted before
returning).  A guarded wave caps new-row weight, retrains a candidate,
calibrates it on golden+replay, evaluates it on the golden subgroups
and replay attacks, and promotes it only if every guard passes;
otherwise the previously active trainer (and the replay buffer) are
kept untouched -- REJECT_ROLLBACK.  An unguarded wave skips the guards
(recorded as ``guards_checked=False``) and always promotes.

CLI ``retrain`` export note: on ACCEPT the candidate is exported via
``export_active``.  On REJECT, if ``--init-tier1``/``--init-tier2`` are
given they are copied verbatim to the out-dir (the orchestrator passes
them only when it has a prior model) together with a calibration.json
built from ``--init-calibration`` when supplied, else ``{"bidir": {}}``.
On REJECT with no init files only that empty calibration.json is
written (no model files are fabricated for a rolled-back wave).
"""

import argparse
import csv
import hashlib
import json
import random
import shutil
import sys
import time
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
_CONTROL_PLANE = str(REPO / "control_plane")
if _CONTROL_PLANE not in sys.path:
    sys.path.insert(0, _CONTROL_PLANE)
import ortho_trainer as ot  # noqa: E402

NUM_FEATURES = 18
ROW_FIELDS = (["feat_%d" % i for i in range(NUM_FEATURES)]
              + ["expert_id", "label", "family", "src_ip", "dst_ip",
                 "src_port", "dst_port", "proto"])
GOLDEN_NORMAL_FAMILIES = ("benign_normal", "benign_flash")
GOLDEN_CHAOS_FAMILIES = ("benign_chaos",)
REPLAY_CAP = 20000


def _to_int(value, default=0):
    try:
        return int(value)
    except Exception:
        try:
            return int(float(str(value)))
        except Exception:
            return default


def _norm_flow_key(key, fallback=0):
    try:
        seq = list(key)
    except Exception:
        seq = [fallback]
    seq = (seq + ["", 0, "", 0, 0])[:5]
    return (str(seq[0]), _to_int(seq[1]), str(seq[2]), _to_int(seq[3]),
            _to_int(seq[4]))


def _hash_arrays(rows):
    """sha256 over X.tobytes() + y.tobytes() + family strings."""
    h = hashlib.sha256()
    h.update(np.asarray(rows.get("X"), dtype=np.int64).tobytes())
    h.update(np.asarray(rows.get("y"), dtype=np.int64).tobytes())
    for fam in rows.get("families") or []:
        h.update(str(fam).encode("utf-8"))
    return h.hexdigest()


def _copy_rows(rows):
    rows = rows or {}
    X = np.asarray(rows.get("X"), dtype=np.int64)
    X = X.reshape(-1, NUM_FEATURES).copy() if X.size else \
        np.empty((0, NUM_FEATURES), dtype=np.int64)
    y = np.asarray(rows.get("y"), dtype=np.int64).reshape(-1).copy()
    n = int(len(y))
    families = [str(f) for f in list(rows.get("families") or [])]
    families = (families + [""] * n)[:n]
    exp = rows.get("expert_ids")
    expert_ids = (np.zeros((n,), dtype=np.int64) if exp is None else
                  np.asarray(exp, dtype=np.int64).reshape(-1).copy())
    expert_ids = np.resize(expert_ids, n)
    keys = list(rows.get("flow_keys") or [])
    flow_keys = [_norm_flow_key(keys[i], i) if i < len(keys) else
                 _norm_flow_key([i], i) for i in range(n)]
    return {"X": X, "y": y, "families": families,
            "expert_ids": expert_ids, "flow_keys": flow_keys}


def _concat_rows(a, b):
    a, b = _copy_rows(a), _copy_rows(b)
    return {"X": np.concatenate([a["X"], b["X"]], axis=0),
            "y": np.concatenate([a["y"], b["y"]]),
            "families": a["families"] + b["families"],
            "expert_ids": np.concatenate([a["expert_ids"],
                                           b["expert_ids"]]),
            "flow_keys": a["flow_keys"] + b["flow_keys"]}


def _subset_rows(rows, idxs):
    rows = _copy_rows(rows)
    idx = [int(i) for i in idxs]
    return {"X": rows["X"][idx] if idx else
            np.empty((0, NUM_FEATURES), dtype=np.int64),
            "y": rows["y"][idx] if idx else
            np.empty((0,), dtype=np.int64),
            "families": [rows["families"][i] for i in idx],
            "expert_ids": rows["expert_ids"][idx] if idx else
            np.empty((0,), dtype=np.int64),
            "flow_keys": [rows["flow_keys"][i] for i in idx]}


def read_rows_csv(path):
    X, y, families, expert_ids, flow_keys = [], [], [], [], []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            X.append([_to_int(row.get("feat_%d" % i)) for i in range(18)])
            y.append(_to_int(row.get("label")))
            families.append(str(row.get("family") or ""))
            expert_ids.append(_to_int(row.get("expert_id")))
            flow_keys.append((str(row.get("src_ip") or ""),
                              _to_int(row.get("src_port")),
                              str(row.get("dst_ip") or ""),
                              _to_int(row.get("dst_port")),
                              _to_int(row.get("proto"))))
    return {"X": np.asarray(X, dtype=np.int64).reshape(-1, NUM_FEATURES),
            "y": np.asarray(y, dtype=np.int64),
            "families": families,
            "expert_ids": np.asarray(expert_ids, dtype=np.int64),
            "flow_keys": flow_keys}


def write_rows_csv(path, X, y, families, expert_ids, flow_keys):
    X = np.asarray(X, dtype=np.int64).reshape(-1, NUM_FEATURES)
    y = np.asarray(y, dtype=np.int64).reshape(-1)
    families = [str(f) for f in list(families)]
    expert_ids = np.asarray(expert_ids, dtype=np.int64).reshape(-1)
    flow_keys = [_norm_flow_key(k) for k in list(flow_keys)]
    out = Path(path)
    if out.parent and str(out.parent):
        out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(ROW_FIELDS)
        for i in range(len(y)):
            key = flow_keys[i] if i < len(flow_keys) else _norm_flow_key([i], i)
            writer.writerow(
                [int(v) for v in X[i]] + [int(expert_ids[i]), int(y[i]),
                                          families[i], key[0], key[2],
                                          int(key[1]), int(key[3]),
                                          int(key[4])])


def _flow_grouped_first(X, flow_keys, min_pkts):
    """Smallest-pkt row per flow key with X[:,0] >= min_pkts.

    Among rows for one flow key meeting the threshold, the row with the
    smallest feat0 (pkt_count) is chosen; ties go to the earliest index.
    Output order is by the chosen index, sorted ascending.
    """
    X = np.asarray(X)
    if X.ndim != 2 or len(X) == 0:
        return []
    best = {}
    for i in range(len(X)):
        feat0 = int(X[i, 0])
        if feat0 < int(min_pkts):
            continue
        key = flow_keys[i] if flow_keys is not None and i < len(flow_keys) \
            else i
        try:
            marker = tuple(key)
        except TypeError:
            marker = str(key)
        cur = best.get(marker)
        if cur is None or feat0 < cur[0] or (
                feat0 == cur[0] and int(i) < cur[1]):
            best[marker] = (feat0, int(i))
    return sorted(idx for _feat0, idx in best.values())


def _calibration_subset(trainer):
    cal = trainer.calibration_ if isinstance(
        getattr(trainer, "calibration_", None), dict) else {}
    return {
        "min_pkts_to_eval": int(cal.get(
            "min_pkts_to_eval", getattr(trainer, "min_pkts_to_eval_", 4))),
        "tier2_vote_threshold": int(cal.get(
            "tier2_vote_threshold", getattr(trainer, "tier2_threshold_", 0))),
        "sticky_weight_x10": int(cal.get("sticky_weight_x10", 20)),
        "tier1_p_ben": float(cal.get("tier1_p_ben", 0.0)),
        "tier1_p_atk": float(cal.get("tier1_p_atk", 0.0)),
        "feasible_tier1": bool(cal.get("feasible_tier1", False)),
        "feasible_tier2": bool(cal.get("feasible_tier2", False)),
    }


def _predict_final(trainer, feat, expert_id):
    res = trainer.predict_cascade(feat, int(expert_id))
    if isinstance(res, (tuple, list)):
        return int(res[1]) if len(res) > 1 else int(res[0])
    return int(res)


class ContinualLearner:
    def __init__(self, golden, replay, alpha_canary=0.05, alpha_chaos=0.08,
                 min_replay_recall=0.75, max_new_weight_frac=0.35, seed=42):
        self.golden = _copy_rows(golden)
        self.replay = _copy_rows(replay)
        self.alpha_canary = float(alpha_canary)
        self.alpha_chaos = float(alpha_chaos)
        self.min_replay_recall = float(min_replay_recall)
        self.max_new_weight_frac = float(max_new_weight_frac)
        self.seed = int(seed)
        self.active_trainer = None
        self.golden_fingerprint = _hash_arrays(self.golden)

    def evaluate(self, trainer):
        try:
            min_pkts = int(getattr(trainer, "min_pkts_to_eval_", 4))
        except Exception:
            min_pkts = 4

        def benign_subgroup(family_set):
            rows = self.golden
            ev = flagged = 0
            for i in _flow_grouped_first(rows["X"], rows["flow_keys"],
                                         min_pkts):
                if int(rows["y"][i]) != 0 or \
                        str(rows["families"][i]) not in family_set:
                    continue
                ev += 1
                if _predict_final(trainer, rows["X"][i],
                                  rows["expert_ids"][i]) == 1:
                    flagged += 1
            return {"evaluated": int(ev), "flagged": int(flagged),
                    "fpr": float(flagged / ev) if ev else 0.0}

        normal_eval = benign_subgroup(set(GOLDEN_NORMAL_FAMILIES))
        chaos_eval = benign_subgroup(set(GOLDEN_CHAOS_FAMILIES))
        rows = self.replay
        atk_ev = atk_tp = 0
        for i in _flow_grouped_first(rows["X"], rows["flow_keys"], min_pkts):
            if int(rows["y"][i]) != 1:
                continue
            atk_ev += 1
            if _predict_final(trainer, rows["X"][i],
                              rows["expert_ids"][i]) == 1:
                atk_tp += 1
        recall = float(atk_tp / atk_ev) if atk_ev else 0.0
        return {
            "golden_normal_fpr": float(normal_eval["fpr"]),
            "golden_chaos_fpr": float(chaos_eval["fpr"]),
            "golden_normal_eval": normal_eval,
            "golden_chaos_eval": chaos_eval,
            "replay_recall": float(recall),
            "replay_eval": {"evaluated": int(atk_ev), "flagged": int(atk_tp),
                            "tp": int(atk_tp), "recall": float(recall)},
        }

    def verify_baseline(self, min_replay_recall=None):
        threshold = float(self.min_replay_recall
                          if min_replay_recall is None
                          else min_replay_recall)
        if self.active_trainer is None:
            return {"pass": False, "reason": "no_active_trainer",
                    "replay_recall": None, "golden_normal_fpr": None,
                    "golden_chaos_fpr": None,
                    "min_replay_recall": float(threshold)}
        ev = self.evaluate(self.active_trainer)
        ok = float(ev["replay_recall"]) >= threshold
        return {"pass": bool(ok),
                "replay_recall": float(ev["replay_recall"]),
                "golden_normal_fpr": float(ev["golden_normal_fpr"]),
                "golden_chaos_fpr": float(ev["golden_chaos_fpr"]),
                "min_replay_recall": float(threshold)}

    def update_wave(self, new_rows, mode="guarded"):
        if mode not in ("guarded", "unguarded"):
            raise ValueError("mode must be 'guarded' or 'unguarded'")
        new_rows = _copy_rows(new_rows)
        n_new = int(len(new_rows["y"]))
        rng = random.Random(self.seed)
        if mode == "guarded":
            n_replay = int(len(self.replay["y"]))
            if n_replay == 0 or self.max_new_weight_frac >= 1.0:
                k = n_new
            elif self.max_new_weight_frac <= 0.0:
                k = 0
            else:
                frac = self.max_new_weight_frac
                k = int(frac / (1.0 - frac) * n_replay)
            k = max(0, min(int(k), n_new))
            shuffled = list(range(n_new))
            rng.shuffle(shuffled)
            selected = sorted(shuffled[:k])
        else:
            selected = list(range(n_new))
        new_used = _subset_rows(new_rows, selected)
        train = _concat_rows(self.replay, new_used)

        t0 = time.monotonic()
        candidate = ot.OrthoGuardTrainer(bidir=True)
        candidate.fit(train["X"], train["y"],
                      expert_ids=train["expert_ids"],
                      families=train["families"])
        validation = _concat_rows(self.golden, self.replay)
        candidate.calibrate(validation["X"], validation["y"],
                            validation["families"],
                            validation["expert_ids"],
                            flow_keys=validation["flow_keys"],
                            alpha_fpr=0.05)
        retrain_ms = float((time.monotonic() - t0) * 1000.0)

        t1 = time.monotonic()
        metrics = self.evaluate(candidate)
        canary_ms = float((time.monotonic() - t1) * 1000.0)

        guarded = mode == "guarded"
        failed = []
        if guarded:
            if metrics["golden_normal_fpr"] > self.alpha_canary:
                failed.append("golden_normal_fpr")
            if metrics["golden_chaos_fpr"] > self.alpha_chaos:
                failed.append("golden_chaos_fpr")
            if metrics["replay_recall"] < self.min_replay_recall:
                failed.append("replay_recall")
        decision = "ACCEPT" if not failed else "REJECT_ROLLBACK"
        promoted = False
        if decision == "ACCEPT":
            self.active_trainer = candidate
            promoted = True
            merged = _concat_rows(self.replay, new_used)
            if len(merged["y"]) > REPLAY_CAP:
                idx = list(range(len(merged["y"])))
                random.Random(self.seed).shuffle(idx)
                merged = _subset_rows(merged, sorted(idx[:REPLAY_CAP]))
            self.replay = merged
        assert _hash_arrays(self.golden) == self.golden_fingerprint

        stats = candidate.stats_ if isinstance(
            getattr(candidate, "stats_", None), dict) else {}
        expert_nodes = stats.get("expert_nodes") or [
            len(candidate.tier2_by_expert.get(e, [])) for e in range(3)]
        return {
            "decision": decision,
            "mode": mode,
            "golden_normal_fpr": float(metrics["golden_normal_fpr"]),
            "golden_chaos_fpr": float(metrics["golden_chaos_fpr"]),
            "golden_normal_eval": metrics["golden_normal_eval"],
            "golden_chaos_eval": metrics["golden_chaos_eval"],
            "replay_recall": float(metrics["replay_recall"]),
            "replay_eval": metrics["replay_eval"],
            "failed_guards": list(failed),
            "guards_checked": bool(guarded),
            "retrain_ms": float(retrain_ms),
            "canary_ms": float(canary_ms),
            "train_rows": int(len(train["y"])),
            "new_rows_used": int(len(new_used["y"])),
            "replay_rows_after": int(len(self.replay["y"])),
            "tier1_nodes": int(stats.get(
                "tier1_nodes", len(candidate.tier1_nodes))),
            "expert_nodes": [int(v) for v in expert_nodes],
            "calibration": _calibration_subset(candidate),
            "promoted": bool(promoted),
        }

    def export_active(self, out_dir):
        if self.active_trainer is None:
            raise ValueError("no active trainer to export")
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        tier1 = out / "tier1.csv"
        tier2 = out / "tier2.csv"
        calib = out / "calibration.json"
        self.active_trainer.export_tier1_csv(str(tier1))
        self.active_trainer.export_tier2_csv(str(tier2))
        with open(calib, "w", encoding="utf-8") as fh:
            json.dump({"bidir": _calibration_subset(self.active_trainer)},
                      fh, indent=2, sort_keys=True)
            fh.write("\n")
        return {"tier1": str(tier1), "tier2": str(tier2),
                "calibration": str(calib)}


def _export_rejected(out_dir, init_tier1, init_tier2, init_calibration):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if init_tier1:
        shutil.copyfile(init_tier1, out / "tier1.csv")
    if init_tier2:
        shutil.copyfile(init_tier2, out / "tier2.csv")
    subset = {}
    if init_calibration:
        with open(init_calibration, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("bidir"), dict):
            subset = data["bidir"]
        elif isinstance(data, dict):
            subset = data
    with open(out / "calibration.json", "w", encoding="utf-8") as fh:
        json.dump({"bidir": subset}, fh, indent=2, sort_keys=True)
        fh.write("\n")


def _main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("retrain")
    p.add_argument("--pool-csv", required=True)
    p.add_argument("--golden-csv", required=True)
    p.add_argument("--replay-csv", required=True)
    p.add_argument("--mode", choices=["guarded", "unguarded"],
                   default="guarded")
    p.add_argument("--alpha-canary", type=float, default=0.05)
    p.add_argument("--alpha-chaos", type=float, default=0.08)
    p.add_argument("--min-replay-recall", type=float, default=0.75)
    p.add_argument("--max-new-weight-frac", type=float, default=0.35)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out-dir", default=None)
    p.add_argument("--init-tier1", default=None)
    p.add_argument("--init-tier2", default=None)
    p.add_argument("--init-calibration", default=None)
    args = parser.parse_args(argv)

    learner = ContinualLearner(
        read_rows_csv(args.golden_csv), read_rows_csv(args.replay_csv),
        alpha_canary=args.alpha_canary, alpha_chaos=args.alpha_chaos,
        min_replay_recall=args.min_replay_recall,
        max_new_weight_frac=args.max_new_weight_frac, seed=args.seed)
    report = learner.update_wave(read_rows_csv(args.pool_csv),
                                 mode=args.mode)
    if args.out_dir:
        if report["promoted"]:
            learner.export_active(args.out_dir)
        else:
            _export_rejected(args.out_dir, args.init_tier1, args.init_tier2,
                             args.init_calibration)
    report = dict(report)
    report["out_dir"] = str(args.out_dir) if args.out_dir else None
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())