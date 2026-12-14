#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 5 continual learner (guarded replay updates).

Managed row sets are separated at construction (each deep-copied):
``replay_train`` is the fit pool, ``replay_val`` is held-out attack
recall only (never fit / calibrate), ``cal_clean`` is the immutable
guarded-mode calibration set (never mutated after construction),
and ``golden_canary`` is sealed (never fit / calibrate, canary
evaluation only).  A guarded wave caps new-row weight with a
per-wave RNG (``seed + wave_counter``, counter incremented on every
call), retrains a candidate on ``replay_train + new_used``,
calibrates it on ``cal_clean`` ONLY, canary-evaluates the candidate
(not the incumbent) on ``golden_canary`` -- overall benign FPR
<= ``alpha_canary``, worst benign-subgroup FPR <= ``alpha_subgroup``,
chaos-subgroup FPR <= ``alpha_chaos`` -- and on held-out
``replay_val`` attack recall >= ``min_replay_recall``; it promotes
only if every guard passes.  On ACCEPT the candidate is adopted and
``replay_train`` becomes the bounded reservoir merge of
``replay_train + new_used`` (cap ``REPLAY_CAP``, per-wave RNG
``seed + 1000 * (wave_index + 1)``); on REJECT_ROLLBACK the active
trainer and ``replay_train`` are kept untouched.  An unguarded wave
calibrates on ``replay_train + new_used`` (naive ablation), skips
the canary gates (recorded as ``guards_checked=False``), and always
promotes unless fit/calibrate fails.  ``cal_clean``, ``replay_val``
and ``golden_canary`` are fingerprinted at construction and
re-verified before ``update_wave`` returns.  Latencies are split
per wave: ``fit_ms`` / ``calibrate_ms`` / ``canary_ms`` /
``total_ms`` (``retrain_ms`` = fit+calibrate is kept for compat).

Legacy compat: ``ContinualLearner(golden, replay)`` maps
``golden -> golden_canary`` and ``replay -> replay_train``.  When
``cal_clean`` is None it defaults to a frozen deep-copy snapshot of
the initial ``replay_train`` rows (never golden rows, never mutated
by later reservoir merges, so wave rows cannot pollute later
calibrations); when ``replay_val`` is None it is empty and
``evaluate`` falls back to ``replay_train`` recall, flagged via
``replay_recall_source``.  Experiments should pass explicit
disjoint sets.  CLI ``retrain`` additionally records
``child_pid`` / ``child_cpu_affinity`` and ``export_ms``.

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
import os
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
try:
    import seed_hygiene as _seed_hygiene  # noqa: E402
except Exception:  # pragma: no cover - sibling module in repo
    _seed_hygiene = None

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



def _empty_rows():
    return {"X": np.empty((0, NUM_FEATURES), dtype=np.int64),
            "y": np.empty((0,), dtype=np.int64), "families": [],
            "expert_ids": np.empty((0,), dtype=np.int64),
            "flow_keys": []}


def _has_explicit_flow_keys(rows):
    if not isinstance(rows, dict):
        return False
    keys = rows.get("flow_keys")
    return bool(keys)


def _keys_for_disjoint(rows_copy, rows_original, namespace):
    """Flow keys for disjointness checks on one managed set.

    Sets that supplied explicit ``flow_keys`` use those (normalized
    by ``_copy_rows``).  Sets without explicit flow keys use
    namespaced index keys ``("<namespace>", i)``: documented
    limitation -- synthetic rows carry no flow identity, so no
    cross-set flow overlap can be detected for them, and index
    keys must not spuriously collide across sets.
    """
    if _has_explicit_flow_keys(rows_original):
        return list(rows_copy.get("flow_keys") or [])
    _y = rows_copy.get("y")
    n = int(len(_y)) if _y is not None else 0
    return [(str(namespace), int(i)) for i in range(n)]


def _assert_disjoint_flow_splits(train_keys, cal_keys, golden_keys,
                                   replay_val_keys):
    """4-way disjointness via seed_hygiene (replay_val = eval slot)."""
    if _seed_hygiene is not None and hasattr(
            _seed_hygiene, "assert_disjoint_flow_splits"):
        return _seed_hygiene.assert_disjoint_flow_splits(
            train_keys, cal_keys, golden_keys, replay_val_keys)
    splits = [("train", set(train_keys)), ("calibration", set(cal_keys)),
              ("golden", set(golden_keys)), ("eval(replay_val)",
                                             set(replay_val_keys))]
    for i in range(len(splits)):
        for j in range(i + 1, len(splits)):
            overlap = splits[i][1] & splits[j][1]
            if overlap:
                raise ValueError(
                    "flow split overlap: %s and %s share %d key(s)"
                    % (splits[i][0], splits[j][0], len(overlap)))
    return None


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
    """Continual learner over separated managed row sets.

    Canonical managed sets: ``replay_train`` (fit pool; legacy
    alias ``replay``), ``replay_val`` (held-out recall only, never
    fit/calibrate), ``cal_clean`` (immutable calibration, deep
    copy, never mutated after construction), ``golden_canary``
    (sealed canary, never fit/calibrate; legacy alias ``golden``).
    See module docstring for the legacy-default rules.
    """

    def __init__(self, golden=None, replay=None, alpha_canary=0.05,
                 alpha_chaos=0.08, min_replay_recall=0.75,
                 max_new_weight_frac=0.35, seed=42,
                 replay_train=None, replay_val=None, cal_clean=None,
                 golden_canary=None, alpha_subgroup=0.08):
        if golden is not None and golden_canary is not None:
            raise ValueError("pass only one of golden / golden_canary")
        if replay is not None and replay_train is not None:
            raise ValueError("pass only one of replay / replay_train")
        golden_src = golden_canary if golden_canary is not None else golden
        replay_src = replay_train if replay_train is not None else replay
        cal_explicit = cal_clean is not None
        train_copy = _copy_rows(replay_src) if replay_src else _empty_rows()
        golden_copy = (_copy_rows(golden_src) if golden_src
                       else _empty_rows())
        replay_val_copy = (_copy_rows(replay_val) if replay_val
                           else _empty_rows())
        if cal_explicit:
            cal_copy = _copy_rows(cal_clean) if cal_clean else _empty_rows()
        else:
            # Frozen snapshot of the initial replay_train rows.
            cal_copy = _copy_rows(train_copy)
        train_keys = _keys_for_disjoint(train_copy, replay_src, "train")
        golden_keys = _keys_for_disjoint(golden_copy, golden_src, "golden")
        replay_val_keys = _keys_for_disjoint(replay_val_copy, replay_val,
                                             "eval")
        if cal_explicit:
            cal_keys = _keys_for_disjoint(cal_copy, cal_clean, "cal")
        else:
            # Derived snapshot equals replay_train by construction,
            # so the cal slot is exempted in the legacy-default
            # case; train/golden/replay_val pairs are still checked
            # (covering cal-vs-golden / cal-vs-replay_val via train).
            cal_keys = []
        _assert_disjoint_flow_splits(train_keys, cal_keys, golden_keys,
                                     replay_val_keys)
        self.golden_canary = golden_copy
        self.golden = self.golden_canary
        self.replay_train = train_copy
        self.replay = self.replay_train
        self.replay_val = replay_val_copy
        self.cal_clean = cal_copy
        self._cal_clean_explicit = bool(cal_explicit)
        self.alpha_canary = float(alpha_canary)
        self.alpha_chaos = float(alpha_chaos)
        self.alpha_subgroup = float(alpha_subgroup)
        self.min_replay_recall = float(min_replay_recall)
        self.max_new_weight_frac = float(max_new_weight_frac)
        self.seed = int(seed)
        self.active_trainer = None
        self.wave_counter = 0
        self.golden_fingerprint = _hash_arrays(self.golden_canary)
        self._immutable_fingerprints = {
            "golden_canary": (int(len(self.golden_canary["y"])),
                              self.golden_fingerprint),
            "cal_clean": (int(len(self.cal_clean["y"])),
                          _hash_arrays(self.cal_clean)),
            "replay_val": (int(len(self.replay_val["y"])),
                           _hash_arrays(self.replay_val)),
        }

    def _verify_immutable_sets(self):
        current = {"golden_canary": self.golden_canary,
                   "cal_clean": self.cal_clean,
                   "replay_val": self.replay_val}
        for name, rows in current.items():
            n0, fp0 = self._immutable_fingerprints[name]
            if int(len(rows["y"])) != int(n0) or _hash_arrays(rows) != fp0:
                raise AssertionError(
                    "immutable managed set mutated: %s" % name)
        if _hash_arrays(self.golden_canary) != self.golden_fingerprint:
            raise AssertionError("golden_canary fingerprint changed")
        return True

    def _evaluate_set(self, trainer, rows):
        """Flow-grouped-first metrics for one arbitrary row set.

        Pure w.r.t. trainer and managed state: rows are copied and
        normalized, never mutated in place, and no incumbent
        trainer state is read or written.
        """
        try:
            min_pkts = int(getattr(trainer, "min_pkts_to_eval_", 4))
        except Exception:
            min_pkts = 4
        rows = _copy_rows(rows) if rows else _empty_rows()
        subgroups = {}
        ben_ev = ben_flag = atk_ev = atk_tp = 0
        for i in _flow_grouped_first(rows["X"], rows["flow_keys"],
                                     min_pkts):
            fam = str(rows["families"][i])
            pred = _predict_final(trainer, rows["X"][i],
                                  rows["expert_ids"][i])
            if int(rows["y"][i]) == 0:
                ent = subgroups.setdefault(
                    fam, {"evaluated": 0, "flagged": 0, "fpr": 0.0})
                ent["evaluated"] += 1
                ben_ev += 1
                if pred == 1:
                    ent["flagged"] += 1
                    ben_flag += 1
            elif int(rows["y"][i]) == 1:
                atk_ev += 1
                if pred == 1:
                    atk_tp += 1
        for ent in subgroups.values():
            ent["fpr"] = (float(ent["flagged"] / ent["evaluated"])
                          if ent["evaluated"] else 0.0)

        def _agg(family_set):
            ev = sum(subgroups[f]["evaluated"] for f in family_set
                     if f in subgroups)
            fl = sum(subgroups[f]["flagged"] for f in family_set
                     if f in subgroups)
            return {"evaluated": int(ev), "flagged": int(fl),
                    "fpr": float(fl / ev) if ev else 0.0}

        overall_fpr = float(ben_flag / ben_ev) if ben_ev else 0.0
        worst_fam = None
        worst_fpr = 0.0
        for fam in sorted(subgroups):
            fpr = float(subgroups[fam]["fpr"])
            if worst_fam is None or fpr > worst_fpr:
                worst_fam, worst_fpr = fam, fpr
        if worst_fam is None:
            # No benign subgroup evaluated: overall-only semantics.
            worst_fpr = float(overall_fpr)
        recall = float(atk_tp / atk_ev) if atk_ev else 0.0
        return {
            "benign_evaluated": int(ben_ev),
            "benign_flagged": int(ben_flag),
            "fpr": float(overall_fpr),
            "overall_fpr": float(overall_fpr),
            "subgroups": subgroups,
            "worst_subgroup": worst_fam,
            "worst_subgroup_fpr": float(worst_fpr),
            "normal_eval": _agg(set(GOLDEN_NORMAL_FAMILIES)),
            "chaos_eval": _agg(set(GOLDEN_CHAOS_FAMILIES)),
            "attack_evaluated": int(atk_ev),
            "attack_tp": int(atk_tp),
            "recall": float(recall),
        }

    def evaluate_rows(self, trainer, rows):
        """Evaluate ``trainer`` on arbitrary rows without touching
        any managed set (candidate canary checks use this via
        ``evaluate``)."""
        return self._evaluate_set(trainer, rows)

    def evaluate(self, trainer, golden_rows=None, replay_val_rows=None,
                 **kw):
        """Evaluate a trainer on golden_canary + replay_val.

        Signature kept: ``evaluate(trainer)`` uses the managed
        ``golden_canary`` and ``replay_val`` sets.  Optional
        ``golden_rows`` / ``replay_val_rows`` (aliases ``golden`` /
        ``golden_canary`` / ``rows`` and ``replay_val`` / ``replay``)
        substitute arbitrary row sets without touching managed
        state.  Legacy keys (``golden_normal_fpr``,
        ``golden_chaos_fpr``, ``replay_recall``, ...) are retained;
        ``replay_recall`` is held-out replay_val recall when a
        non-empty replay_val is in effect, else the legacy
        replay_train fallback (see ``replay_recall_source``).
        """
        if kw:
            for _k, _v in list(kw.items()):
                if _k in ("golden", "golden_canary", "rows"):
                    if golden_rows is not None:
                        raise TypeError(
                            "multiple values for golden rows in evaluate()")
                    golden_rows = _v
                elif _k in ("replay_val", "replay"):
                    if replay_val_rows is not None:
                        raise TypeError(
                            "multiple values for replay_val rows in evaluate()")
                    replay_val_rows = _v
                else:
                    raise TypeError(
                        "evaluate() got unexpected keyword %r" % (_k,))
        golden_src = self.golden_canary if golden_rows is None else golden_rows
        val_src = self.replay_val if replay_val_rows is None else replay_val_rows
        golden_m = self._evaluate_set(trainer, golden_src)
        val_m = self._evaluate_set(trainer, val_src)

        def _nrows(src):
            try:
                yv = src.get("y") if isinstance(src, dict) else None
                return int(len(yv)) if yv is not None else 0
            except Exception:
                return 0

        heldout_available = _nrows(val_src) > 0
        train_m = None
        if heldout_available:
            replay_recall = float(val_m["recall"])
            replay_source = "replay_val_heldout"
            chosen = val_m
        else:
            train_m = self._evaluate_set(trainer, self.replay_train)
            replay_recall = float(train_m["recall"])
            replay_source = "replay_train_legacy_fallback"
            chosen = train_m
        heldout_recall = float(val_m["recall"]) if heldout_available else None
        return {
            "golden_normal_fpr": float(golden_m["normal_eval"]["fpr"]),
            "golden_chaos_fpr": float(golden_m["chaos_eval"]["fpr"]),
            "golden_normal_eval": golden_m["normal_eval"],
            "golden_chaos_eval": golden_m["chaos_eval"],
            "golden_fpr": float(golden_m["overall_fpr"]),
            "golden_eval": {"evaluated": int(golden_m["benign_evaluated"]),
                            "flagged": int(golden_m["benign_flagged"]),
                            "fpr": float(golden_m["overall_fpr"])},
            "golden_subgroups": golden_m["subgroups"],
            "golden_worst_subgroup_fpr": float(
                golden_m["worst_subgroup_fpr"]),
            "golden_worst_subgroup": golden_m["worst_subgroup"],
            "golden_attack_recall": float(golden_m["recall"]),
            "replay_recall": float(replay_recall),
            "replay_eval": {"evaluated": int(chosen["attack_evaluated"]),
                            "flagged": int(chosen["attack_tp"]),
                            "tp": int(chosen["attack_tp"]),
                            "recall": float(replay_recall)},
            "replay_recall_source": replay_source,
            "replay_attack_recall_heldout": heldout_recall,
            "replay_val_recall": heldout_recall,
            "replay_val_eval": {
                "evaluated": int(val_m["attack_evaluated"]),
                "flagged": int(val_m["attack_tp"]),
                "tp": int(val_m["attack_tp"]),
                "recall": heldout_recall},
            "heldout_available": bool(heldout_available),
            "replay_train_recall": (float(train_m["recall"])
                                    if train_m is not None else None),
            "replay_train_eval": (
                {"evaluated": int(train_m["attack_evaluated"]),
                 "flagged": int(train_m["attack_tp"]),
                 "tp": int(train_m["attack_tp"]),
                 "recall": float(train_m["recall"])}
                if train_m is not None else
                {"evaluated": 0, "flagged": 0, "tp": 0, "recall": None}),
        }

    def verify_baseline(self, min_replay_recall=None):
        threshold = float(self.min_replay_recall
                          if min_replay_recall is None
                          else min_replay_recall)
        if self.active_trainer is None:
            return {"pass": False, "reason": "no_active_trainer",
                    "replay_recall": None, "golden_normal_fpr": None,
                    "golden_chaos_fpr": None,
                    "min_replay_recall": float(threshold),
                    "replay_recall_source": None,
                    "replay_attack_recall_heldout": None,
                    "golden_fpr": None,
                    "golden_worst_subgroup_fpr": None}
        ev = self.evaluate(self.active_trainer)
        ok = float(ev["replay_recall"]) >= threshold
        return {"pass": bool(ok),
                "replay_recall": float(ev["replay_recall"]),
                "golden_normal_fpr": float(ev["golden_normal_fpr"]),
                "golden_chaos_fpr": float(ev["golden_chaos_fpr"]),
                "min_replay_recall": float(threshold),
                "replay_recall_source": ev["replay_recall_source"],
                "replay_attack_recall_heldout":
                    ev["replay_attack_recall_heldout"],
                "golden_fpr": float(ev["golden_fpr"]),
                "golden_worst_subgroup_fpr": float(
                    ev["golden_worst_subgroup_fpr"])}

    def update_wave(self, new_rows, mode="guarded"):
        """Fit/calibrate a candidate on one labeled wave.

        Guarded: new-row subsample bounded by
        ``max_new_weight_frac`` with per-wave RNG ``seed +
        wave_counter`` (counter incremented every call, simple
        shuffle-take, not stratified); candidate trained on
        ``replay_train + new_used``; calibrated on ``cal_clean``
        ONLY; gates on golden_canary overall FPR
        (``alpha_canary``), worst benign-subgroup FPR
        (``alpha_subgroup``, subgroups = benign families in
        golden_canary; overall-only when none evaluated), chaos
        FPR (``alpha_chaos``, legacy guard), and held-out
        ``replay_val`` attack recall (``min_replay_recall``; legacy
        train-recall fallback only when no replay_val supplied).
        Unguarded: all new rows, calibrated on
        ``replay_train + new_used``, no canary gates.  Returns
        ``used_indices`` (indices into ``new_rows`` actually
        trained on), decision/metrics and split latencies
        ``fit_ms`` / ``calibrate_ms`` / ``canary_ms`` / ``total_ms``.
        """
        if mode not in ("guarded", "unguarded"):
            raise ValueError("mode must be 'guarded' or 'unguarded'")
        t_wave0 = time.perf_counter()
        wave_index = int(getattr(self, "wave_counter", 0))
        self.wave_counter = wave_index + 1
        new_rows_c = _copy_rows(new_rows) if new_rows else _empty_rows()
        n_new = int(len(new_rows_c["y"]))
        guarded = mode == "guarded"
        if guarded:
            n_replay = int(len(self.replay_train["y"]))
            if n_replay == 0 or self.max_new_weight_frac >= 1.0:
                k = n_new
            elif self.max_new_weight_frac <= 0.0:
                k = 0
            else:
                frac = self.max_new_weight_frac
                k = int(frac / (1.0 - frac) * n_replay)
            k = max(0, min(int(k), n_new))
            rng = random.Random(int(self.seed) + wave_index)
            shuffled = list(range(n_new))
            rng.shuffle(shuffled)
            selected = sorted(shuffled[:k])
        else:
            selected = list(range(n_new))
        new_used = _subset_rows(new_rows_c, selected)
        train = _concat_rows(self.replay_train, new_used)
        if guarded and int(len(self.cal_clean["y"])) == 0:
            raise ValueError(
                "guarded update_wave requires non-empty cal_clean "
                "(pass cal_clean=... or a non-empty replay_train)")
        t0 = time.perf_counter()
        candidate = ot.OrthoGuardTrainer(bidir=True)
        candidate.fit(train["X"], train["y"],
                      expert_ids=train["expert_ids"],
                      families=train["families"])
        fit_ms = float((time.perf_counter() - t0) * 1000.0)
        if guarded:
            cal_rows = self.cal_clean
            cal_source = "cal_clean"
        else:
            cal_rows = train
            cal_source = "replay_train_plus_new_used_unguarded"
        cal_pass = _copy_rows(cal_rows)
        t1 = time.perf_counter()
        candidate.calibrate(cal_pass["X"], cal_pass["y"],
                            cal_pass["families"],
                            cal_pass["expert_ids"],
                            flow_keys=cal_pass["flow_keys"],
                            alpha_fpr=0.05)
        calibrate_ms = float((time.perf_counter() - t1) * 1000.0)
        t2 = time.perf_counter()
        metrics = self.evaluate(candidate)
        canary_ms = float((time.perf_counter() - t2) * 1000.0)
        heldout_available = bool(metrics.get("heldout_available"))
        heldout_recall = metrics.get("replay_attack_recall_heldout")
        failed = []
        if guarded:
            if float(metrics["golden_fpr"]) > self.alpha_canary:
                failed.append("golden_fpr")
            if float(metrics["golden_worst_subgroup_fpr"]) > \
                    float(self.alpha_subgroup):
                failed.append("golden_worst_subgroup_fpr")
            if float(metrics["golden_chaos_fpr"]) > self.alpha_chaos:
                failed.append("golden_chaos_fpr")
            if heldout_available:
                if float(heldout_recall) < self.min_replay_recall:
                    failed.append("replay_attack_recall_heldout")
            elif float(metrics["replay_recall"]) < self.min_replay_recall:
                failed.append("replay_recall_legacy_fallback")
        decision = "ACCEPT" if not failed else "REJECT_ROLLBACK"
        promoted = False
        if decision == "ACCEPT":
            self.active_trainer = candidate
            promoted = True
            merged = _concat_rows(self.replay_train, new_used)
            if len(merged["y"]) > REPLAY_CAP:
                reservoir_rng = random.Random(
                    int(self.seed) + 1000 * (wave_index + 1))
                idx = list(range(len(merged["y"])))
                reservoir_rng.shuffle(idx)
                merged = _subset_rows(merged, sorted(idx[:REPLAY_CAP]))
            self.replay_train = merged
            self.replay = self.replay_train
        self._verify_immutable_sets()
        total_ms = float((time.perf_counter() - t_wave0) * 1000.0)
        stats = candidate.stats_ if isinstance(
            getattr(candidate, "stats_", None), dict) else {}
        expert_nodes = stats.get("expert_nodes") or [
            len(candidate.tier2_by_expert.get(e, [])) for e in range(3)]
        return {
            "decision": decision,
            "mode": mode,
            "wave_index": int(wave_index),
            "golden_normal_fpr": float(metrics["golden_normal_fpr"]),
            "golden_chaos_fpr": float(metrics["golden_chaos_fpr"]),
            "golden_normal_eval": metrics["golden_normal_eval"],
            "golden_chaos_eval": metrics["golden_chaos_eval"],
            "golden_fpr": float(metrics["golden_fpr"]),
            "golden_eval": metrics["golden_eval"],
            "golden_worst_subgroup_fpr": float(
                metrics["golden_worst_subgroup_fpr"]),
            "golden_worst_subgroup": metrics["golden_worst_subgroup"],
            "golden_subgroups": metrics["golden_subgroups"],
            "alpha_canary": float(self.alpha_canary),
            "alpha_subgroup": float(self.alpha_subgroup),
            "alpha_chaos": float(self.alpha_chaos),
            "replay_recall": float(metrics["replay_recall"]),
            "replay_eval": metrics["replay_eval"],
            "replay_attack_recall_heldout": heldout_recall,
            "replay_val_recall": heldout_recall,
            "replay_val_eval": metrics["replay_val_eval"],
            "replay_train_recall": metrics["replay_train_recall"],
            "replay_recall_source": metrics["replay_recall_source"],
            "heldout_available": bool(heldout_available),
            "failed_guards": list(failed),
            "guards_checked": bool(guarded),
            "used_indices": [int(i) for i in selected],
            "calibration_source": cal_source,
            "cal_rows": int(len(cal_rows["y"])),
            "fit_ms": float(fit_ms),
            "calibrate_ms": float(calibrate_ms),
            "canary_ms": float(canary_ms),
            "total_ms": float(total_ms),
            "retrain_ms": float(fit_ms + calibrate_ms),
            "train_rows": int(len(train["y"])),
            "new_rows_used": int(len(new_used["y"])),
            "replay_rows_after": int(len(self.replay_train["y"])),
            "tier1_nodes": int(stats.get(
                "tier1_nodes", len(candidate.tier1_nodes))),
            "expert_nodes": [int(v) for v in expert_nodes],
            "calibration": _calibration_subset(candidate),
            "promoted": bool(promoted),
            "immutable_verified": True,
        }

    def export_active(self, out_dir):
        if self.active_trainer is None:
            raise ValueError("no active trainer to export")
        _t0 = time.perf_counter()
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
                "calibration": str(calib),
                "export_ms": float((time.perf_counter() - _t0) * 1000.0)}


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
    p.add_argument("--alpha-subgroup", type=float, default=0.08)
    p.add_argument("--min-replay-recall", type=float, default=0.75)
    p.add_argument("--max-new-weight-frac", type=float, default=0.35)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out-dir", default=None)
    p.add_argument("--init-tier1", default=None)
    p.add_argument("--init-tier2", default=None)
    p.add_argument("--init-calibration", default=None)
    p.add_argument("--replay-val-csv", default=None)
    p.add_argument("--cal-clean-csv", default=None)
    args = parser.parse_args(argv)

    learner = ContinualLearner(
        read_rows_csv(args.golden_csv), read_rows_csv(args.replay_csv),
        alpha_canary=args.alpha_canary, alpha_chaos=args.alpha_chaos,
        alpha_subgroup=args.alpha_subgroup,
        min_replay_recall=args.min_replay_recall,
        max_new_weight_frac=args.max_new_weight_frac, seed=args.seed,
        replay_val=(read_rows_csv(args.replay_val_csv)
                    if args.replay_val_csv else None),
        cal_clean=(read_rows_csv(args.cal_clean_csv)
                   if args.cal_clean_csv else None))
    report = learner.update_wave(read_rows_csv(args.pool_csv),
                                 mode=args.mode)
    export_ms = None
    if args.out_dir:
        _t_exp = time.perf_counter()
        if report["promoted"]:
            _exp = learner.export_active(args.out_dir)
            export_ms = _exp.get("export_ms")
        else:
            _export_rejected(args.out_dir, args.init_tier1, args.init_tier2,
                             args.init_calibration)
        if export_ms is None:
            export_ms = float((time.perf_counter() - _t_exp) * 1000.0)
    report = dict(report)
    report["out_dir"] = str(args.out_dir) if args.out_dir else None
    report["export_ms"] = export_ms
    report["child_pid"] = int(os.getpid())
    try:
        report["child_cpu_affinity"] = [int(v) for v in
                                        sorted(os.sched_getaffinity(0))]
    except (AttributeError, OSError, ValueError):
        report["child_cpu_affinity"] = []
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())