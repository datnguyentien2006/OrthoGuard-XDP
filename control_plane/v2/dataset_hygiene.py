#!/usr/bin/env python3
"""Anti-leakage split engine + shortcut/bias auditor for v2 shards.

Reads labeled Parquet shards (control_plane/v2/schema_v2.py schema),
hard-verifies the ABI lock, assigns deterministic temporal +
flow-disjoint train/cal/test splits with an immutable golden_benign
subset, generates LODO folds and audits short/long coverage, single-
feature shortcuts and single-class sources.

Memory: O(unique flows); snapshots are streamed batch by batch.
"""
import hashlib
import hmac
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2


SPLIT_NAMES = ("train", "cal", "golden_benign", "test")

# Cohort quarantine: modern real-stack captures are evaluated in their own
# holdout track and never inflate public-dataset LODO scores.
PUBLIC_COHORT = "public_internet"
MODERN_COHORT = "modern_realstack_cia"
MODERN_DATASET_ID = "og_modern_cia"


def cohort_group_of(dataset_id):
    return MODERN_COHORT if dataset_id == MODERN_DATASET_ID else PUBLIC_COHORT


def _flow_meta_batch(batch, flows):
    d = batch.to_pydict()
    for uid, ts, yb, yf, hh in zip(d["flow_uid"], d["first_ts_us"],
                                  d["y_bin"], d["y_family"],
                                  d["host_pair_hash"]):
        cur = flows.get(uid)
        if cur is None:
            flows[uid] = (int(ts), int(yb), int(yf), hh)
            continue
        if cur[0] != int(ts) or cur[3] != hh:
            raise schema_v2.SchemaError(
                "flow_uid %s has inconsistent per-flow metadata" % uid)
        # Labels may legitimately transition at an attack onset
        # (e.g. Kitsune benign prefix -> attack). Keep the most severe
        # label for split stratification; the whole flow stays in one split.
        flows[uid] = (cur[0], max(cur[1], int(yb)), max(cur[2], int(yf)), hh)


def collect_flows(shard_paths, batch_size=65536):
    """Stream shards -> {dataset_id: {flow_uid: (ts, y_bin, y_family, hash)}}.

    Also verifies the ABI lock and schema of every shard.
    """
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    datasets = defaultdict(dict)
    expected = schema_v2.parquet_schema()
    for path in shard_paths:
        pf = pq.ParquetFile(path)
        if pf.schema_arrow.names != expected.names:
            raise schema_v2.SchemaError(
                "%s: columns deviate from ABI v2" % path)
        for batch in pf.iter_batches(batch_size=batch_size,
                                    columns=["abi_sha256", "dataset_id",
                                             "flow_uid", "first_ts_us",
                                             "y_bin", "y_family",
                                             "host_pair_hash"]):
            if batch.num_rows == 0:
                continue
            abis = set(batch.column("abi_sha256").to_pylist())
            if abis != {schema_v2.ABI_SHA256}:
                raise schema_v2.SchemaError(
                    "%s: abi_sha256 mismatch %s" % (path, sorted(abis)))
            d = batch.to_pydict()
            for did in set(d["dataset_id"]):
                sub = batch.filter(
                    pc.equal(batch.column("dataset_id"), did))
                _flow_meta_batch(sub, datasets[did])
    return dict(datasets)


def coverage_counts(shard_paths, batch_size=65536):
    """Snapshot-level counters for the short/long coverage report."""
    import pyarrow.parquet as pq

    cov = Counter()
    for path in shard_paths:
        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(
                batch_size=batch_size,
                columns=["dataset_id", "y_bin", "y_family",
                         "is_short_flow", "eval_stage"]):
            d = batch.to_pydict()
            for did, yb, yf, sh, st in zip(
                    d["dataset_id"], d["y_bin"], d["y_family"],
                    d["is_short_flow"], d["eval_stage"]):
                cov[(did, int(yb), int(yf), int(sh), int(st))] += 1
    return cov


def assign_splits(flows, golden_mod=20, train_frac=0.7, cal_frac=0.1):
    """Deterministic temporal + flow-disjoint split assignment.

    golden_benign is carved from benign flows first (immutable, never
    overlapping the others); the remainder is split in temporal order.
    """
    ordered = sorted(flows.items(), key=lambda kv: (kv[1][0], kv[0]))
    golden = {uid for uid, meta in ordered
              if meta[1] == 0 and _stable_int(uid) % golden_mod == 0}
    rest = [uid for uid, _ in ordered if uid not in golden]
    n = len(rest)
    n_train = int(n * train_frac)
    n_cal = int(n * cal_frac)
    out = {"train": rest[:n_train],
           "cal": rest[n_train:n_train + n_cal],
           "test": rest[n_train + n_cal:],
           "golden_benign": sorted(golden)}
    return out


def _stable_int(text):
    return int(hashlib.sha256(str(text).encode("utf-8")).hexdigest()[:8], 16)


def overlap_check(splits):
    sets = {k: set(v) for k, v in splits.items()}
    pairs = {}
    names = list(SPLIT_NAMES)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            pairs["%s__%s" % (a, b)] = len(sets[a] & sets[b])
    assert all(v == 0 for v in pairs.values()), ("split overlap", pairs)
    return pairs


def host_pair_overlap(flows, splits):
    train = {flows[u][3] for u in splits["train"]}
    test = [flows[u][3] for u in splits["test"]]
    hit = sum(1 for h in test if h in train)
    return {"test_flows": len(test),
            "test_host_pairs": len(set(test)),
            "test_host_pairs_seen_in_train": len({h for h in test
                                                 if h in train}),
            "test_flows_with_train_host_pair": hit,
            "overlap_rate": round(hit / len(test), 6) if test else 0.0}


def lodo_folds(datasets, heldout_mawi_frac=0.2):
    """Two-class-guaranteed LODO folds.

    datasets: {dataset_id: {"y_bin": {"0": n_benign, "1": n_attack}}}.
    Native two-class datasets form a clean fold alone; a pure-ATTACK
    cohort is paired with a held-out temporal slice of mawi_benign
    (strictly excluded from lodo_train); a pure-benign cohort (mawi
    itself) is marked single-class and produces no fold.
    """
    ids = sorted(d for d in datasets if cohort_group_of(d) == PUBLIC_COHORT)
    if len(ids) < 2:
        return []
    mawi = datasets.get("mawi_benign", {}).get("y_bin", {})
    mawi_benign = int(mawi.get("0", 0))
    folds = []
    for d in ids:
        yb = datasets[d].get("y_bin", {})
        n0, n1 = int(yb.get("0", 0)), int(yb.get("1", 0))
        others = [x for x in ids if x != d]
        if n0 > 0 and n1 > 0:
            folds.append({"fold": len(folds), "lodo_test": [d],
                          "lodo_train": others,
                          "eval_mode": "native_two_class",
                          "n_benign": n0, "n_attack": n1})
        elif n1 > 0 and n0 == 0 and mawi_benign > 0:
            train = [x for x in others if x != "mawi_benign"]
            n_slice = max(1, int(round(mawi_benign * heldout_mawi_frac)))
            folds.append({
                "fold": len(folds),
                "lodo_test": [d, "mawi_benign"],
                "lodo_train": train,
                "eval_mode": "paired_with_heldout_mawi",
                "n_attack": n1,
                "n_benign": n_slice,
                "heldout_mawi": {
                    "dataset_id": "mawi_benign",
                    "slice_frac": heldout_mawi_frac,
                    "slice_policy": "temporal tail: last slice_frac of mawi_benign flows by first_ts_us",
                    "excluded_from_lodo_train": True,
                }})
    return folds


def rank_auc(values, labels):
    """Tie-aware rank ROC-AUC in pure Python. None if a class is absent."""
    n_pos = sum(1 for y in labels if y == 1)
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    pairs = sorted(zip(values, labels))
    ranks = [0.0] * len(pairs)
    i = 0
    while i < len(pairs):
        j = i
        while j + 1 < len(pairs) and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg
        i = j + 1
    sum_pos = sum(r for r, (_, y) in zip(ranks, pairs) if y == 1)
    return (sum_pos - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def sample_train_rows(shard_paths, train_uids, cap=100000, batch_size=65536):
    """Deterministic stride sample of train-split rows for the AUC audit."""
    total = _count_train_rows(shard_paths, train_uids, batch_size)
    stride = max(1, total // cap) if cap else 1
    feats = {c: [] for c in schema_v2.FEATURE_COLUMNS}
    labels = []
    seen = 0
    import pyarrow.parquet as pq

    for path in shard_paths:
        pf = pq.ParquetFile(path)
        cols = ["flow_uid", "y_bin"] + schema_v2.FEATURE_COLUMNS
        for batch in pf.iter_batches(batch_size=batch_size, columns=cols):
            d = batch.to_pydict()
            for i, uid in enumerate(d["flow_uid"]):
                if uid not in train_uids:
                    continue
                if seen % stride == 0 and len(labels) < cap:
                    labels.append(int(d["y_bin"][i]))
                    for f in schema_v2.FEATURE_COLUMNS:
                        feats[f].append(int(d[f][i]))
                seen += 1
    return feats, labels


def _count_train_rows(shard_paths, train_uids, batch_size):
    import pyarrow.parquet as pq

    n = 0
    for path in shard_paths:
        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(batch_size=batch_size,
                                    columns=["flow_uid"]):
            for uid in batch.column("flow_uid").to_pylist():
                if uid in train_uids:
                    n += 1
    return n


def shortcut_audit(feats, labels, hi=0.985, lo=0.015):
    out = {}
    warned = []
    for c in schema_v2.FEATURE_COLUMNS:
        auc = rank_auc(feats[c], labels)
        flag = auc is not None and (auc > hi or auc < lo)
        out[c] = {"auc": None if auc is None else round(auc, 6),
                  "flag": bool(flag)}
        if flag:
            warned.append({"feature": c, "auc": round(auc, 6)})
    return {"rows": len(labels),
            "positives": sum(labels),
            "auc_hi": hi, "auc_lo": lo,
            "features": out, "shortcut_warnings": warned}


def build_manifest(shard_paths, auc_cap=100000, golden_mod=20,
                   train_frac=0.7, cal_frac=0.1, auc_hi=0.985,
                   auc_lo=0.015, batch_size=65536):
    flows_by_ds = collect_flows(shard_paths, batch_size)
    cov = coverage_counts(shard_paths, batch_size)
    per_ds = {}
    split_of_flow = {}
    all_train = set()
    for did in sorted(flows_by_ds):
        flows = flows_by_ds[did]
        paths_ds = _dataset_paths(shard_paths, did)
        splits = assign_splits(flows, golden_mod=golden_mod,
                               train_frac=train_frac, cal_frac=cal_frac)
        pairs = overlap_check(splits)
        for name, uids in splits.items():
            for u in uids:
                split_of_flow[u] = name
        all_train |= set(splits["train"])
        yb = Counter(m[1] for m in flows.values())
        yf = Counter(m[2] for m in flows.values())
        snaps = sum(v for k, v in cov.items() if k[0] == did)
        per_ds[did] = {
            "shards": paths_ds,
            "flows": len(flows),
            "snapshots": snaps,
            "y_bin": {str(k): v for k, v in sorted(yb.items())},
            "y_family": {str(k): v for k, v in sorted(yf.items())},
            "splits": {k: {"flows": len(v)} for k, v in splits.items()},
            "flow_overlap": pairs,
            "host_pair_overlap_train_test": host_pair_overlap(flows, splits),
            "source_balance_warning": len(yb) < 2,
            "single_class_cohort": len(yb) < 2,
            "cohort_group": cohort_group_of(did),
            "only_classes_present": sorted(
                schema_v2.FAMILY_NAMES[k] for k in yb),
        }
    feats, labels = sample_train_rows(shard_paths, all_train,
                                      cap=auc_cap, batch_size=batch_size)
    manifest = {
        "abi_sha256": schema_v2.ABI_SHA256,
        "num_datasets": len(per_ds),
        "num_shards": len(list(shard_paths)),
        "num_flows": sum(v["flows"] for v in per_ds.values()),
        "num_snapshots": sum(v["snapshots"] for v in per_ds.values()),
        "datasets": per_ds,
        "lodo_folds": lodo_folds(per_ds),
        "cohort_groups": {
            PUBLIC_COHORT: sorted(d for d in per_ds
                                  if cohort_group_of(d) == PUBLIC_COHORT),
            MODERN_COHORT: sorted(d for d in per_ds
                                  if cohort_group_of(d) == MODERN_COHORT),
        },
        "modern_cia_track": {
            "datasets": sorted(d for d in per_ds
                               if cohort_group_of(d) == MODERN_COHORT),
            "policy": "evaluated in its own holdout track; NEVER used to inflate public-dataset LODO scores",
        },
        "shortcut_audit": shortcut_audit(feats, labels, hi=auc_hi,
                                         lo=auc_lo),
        "short_flow_coverage": _coverage_report(cov),
        "split_params": {"golden_mod": golden_mod,
                         "train_frac": train_frac, "cal_frac": cal_frac,
                         "temporal_order": "first_ts_us then flow_uid",
                         "auc_cap": auc_cap},
    }
    return sign_manifest(manifest)


def _dataset_paths(shard_paths, did):
    return [p for p in shard_paths if did in Path(p).name]


def _coverage_report(cov):
    rows = []
    tot = Counter()
    for (did, yb, yf, sh, st), n in sorted(cov.items()):
        rows.append({"dataset_id": did, "y_bin": yb, "y_family": yf,
                     "is_short_flow": sh, "eval_stage": st, "snapshots": n})
        tot[(did, sh)] += n
    overall = {"short_snapshots": sum(v for (d, s), v in tot.items() if s),
               "long_snapshots": sum(v for (d, s), v in tot.items()
                                     if not s)}
    n = max(1, overall["short_snapshots"] + overall["long_snapshots"])
    overall["short_pct"] = round(100.0 * overall["short_snapshots"] / n, 3)
    return {"by_dataset_ybin_yfamily": rows, "overall": overall}


def sign_manifest(m):
    body = {k: v for k, v in m.items() if k != "signature"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    sig = {"sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest()}
    key = os.environ.get("ORTHOGUARD_MANIFEST_KEY")
    if key:
        sig["hmac_sha256"] = hmac.new(
            key.encode("utf-8"), canon.encode("utf-8"),
            hashlib.sha256).hexdigest()
        sig["hmac_key"] = "env:ORTHOGUARD_MANIFEST_KEY"
    m["signature"] = sig
    return m


def verify_manifest(m):
    body = {k: v for k, v in m.items() if k != "signature"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    want = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    got = (m.get("signature") or {}).get("sha256")
    return got == want
