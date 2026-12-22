#!/usr/bin/env python3
"""Typed low-RAM Parquet loader for multi-million-flow distillation.

Streams ABI-locked shards in 250k-row batches into compact NumPy arrays
(no multi-million Python strings): X int32 (N,30), int8/int16 metadata,
float32 weights, uint64 flow-uid hashes. Two-pass stratified capping
keeps minority C-I-A strata alive under a global row budget.

Budget check: 30*4 + 4 (int8 fields) + 4 (subtype int16) + 4 + 8
= 140 bytes/row -> 10M rows ~ 1.4 GB of core arrays.
"""
import gc
import hashlib
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402
from control_plane.v2.dataset_hygiene import MODERN_DATASET_ID  # noqa: E402

FEATS = schema_v2.FEATURE_COLUMNS
BATCH = 250000
MIN_STRATUM_KEEP = 1000
# split_code conventions: -1 = temporal assign_splits (public datasets),
# 0/1/3 = train/cal/test routed by modern shard filename role.
SPLIT_UNROUTED = -1
SPLIT_TRAIN, SPLIT_CAL, SPLIT_TEST = 0, 1, 3


def _uid_hash(s, cache):
    h = cache.get(s)
    if h is None:
        h = np.uint64(int.from_bytes(
            hashlib.blake2b(s.encode("utf-8"), digest_size=8).digest(),
            "little"))
        if len(cache) < 5000000:
            cache[s] = h
    return h


class TypedCorpus:
    def __init__(self, X, y_bin, y_family, eval_stage, is_short_flow,
                 split_code, dataset_code, subtype_code, flow_snap_weight,
                 flow_uid_hash, datasets, subtypes, splits,
                 first_ts_us=None, pkt_idx=None):
        self.X = X
        self.y_bin = y_bin
        self.y_family = y_family
        self.eval_stage = eval_stage
        self.is_short_flow = is_short_flow
        self.split_code = split_code
        self.dataset_code = dataset_code
        self.subtype_code = subtype_code
        self.flow_snap_weight = flow_snap_weight
        self.flow_uid_hash = flow_uid_hash
        self.datasets = datasets
        self.subtypes = subtypes
        self.splits = splits
        self.first_ts_us = (first_ts_us if first_ts_us is not None
                            else np.zeros(len(y_bin), dtype=np.int64))
        self.pkt_idx = (pkt_idx if pkt_idx is not None
                        else np.zeros(len(y_bin), dtype=np.int32))

    def __len__(self):
        return len(self.y_bin)

    @property
    def bytes_per_row(self):
        return (self.X.dtype.itemsize * self.X.shape[1]
                + self.y_bin.dtype.itemsize + self.y_family.dtype.itemsize
                + self.eval_stage.dtype.itemsize
                + self.is_short_flow.dtype.itemsize
                + self.split_code.dtype.itemsize
                + self.dataset_code.dtype.itemsize
                + self.subtype_code.dtype.itemsize
                + self.flow_snap_weight.dtype.itemsize
                + self.flow_uid_hash.dtype.itemsize
                + self.first_ts_us.dtype.itemsize
                + self.pkt_idx.dtype.itemsize)

    @property
    def nbytes(self):
        return int(self.bytes_per_row * len(self))


def _shard_batches(path, cols):
    import pyarrow.parquet as pq

    pf = pq.ParquetFile(path)
    yield from pf.iter_batches(batch_size=BATCH, columns=cols)


def _stratum_counts(paths, abi_expected):
    counts = {}
    for p in paths:
        for b in _shard_batches(p, ["abi_sha256", "dataset_id", "y_family",
                                   "eval_stage"]):
            if b.num_rows == 0:
                continue
            abis = set(b.column("abi_sha256").to_pylist())
            if abis != {abi_expected}:
                raise schema_v2.SchemaError(
                    "%s: abi_sha256 mismatch %s" % (p, sorted(abis)))
            d = b.to_pydict()
            for did, fam, stage in zip(d["dataset_id"], d["y_family"],
                                      d["eval_stage"]):
                k = (did, int(fam), int(stage))
                counts[k] = counts.get(k, 0) + 1
    return counts


def load_shards(paths, max_rows=None, abi_expected=schema_v2.ABI_SHA256,
                min_stratum_keep=MIN_STRATUM_KEEP, dataset_caps=None,
                per_cell_cap=None):
    """Load shards into a TypedCorpus with RAM-safe streaming caps.

    dataset_caps: {dataset_id: max flows} - deterministic flow-hash
    downsampling per (dataset, family) cell inside the batch reader, so
    every snapshot of a kept flow stays together (causal integrity).
    """
    paths = [str(p) for p in paths]
    counts = _stratum_counts(paths, abi_expected)
    total = sum(counts.values()) or 1
    cell_total = {}
    for (did, fam, _stage), n in counts.items():
        cell_total[(did, fam)] = cell_total.get((did, fam), 0) + n
    cell_thr = {}
    caps = dataset_caps or {}
    for (did, fam), n in cell_total.items():
        cap = caps.get(did, per_cell_cap)
        if cap is None:
            cell_thr[(did, fam)] = 10000
        else:
            flows = max(1, n)  # ~1 row per flow on average; cap is in flows
            frac = min(1.0, cap / flows)
            cell_thr[(did, fam)] = max(1, int(round(frac * 10000)))
    keep_frac = {}
    for k, n in counts.items():
        if max_rows and total > max_rows:
            keep = max(min_stratum_keep, int(n * max_rows / total))
        else:
            keep = n
        keep_frac[k] = (min(1.0, keep / n) if n else 1.0, n)
    seen = {}
    cols = ["abi_sha256", "dataset_id", "flow_uid", "y_bin", "y_family",
            "y_subtype", "eval_stage", "is_short_flow", "flow_snap_weight",
            "first_ts_us", "pkt_idx"] + FEATS
    datasets, subtypes = [], []
    ds_id, sub_id = {}, {}
    uid_cache = {}
    chunks = {c: [] for c in FEATS}
    meta = {c: [] for c in ("y_bin", "y_family", "eval_stage",
                           "is_short_flow", "dataset_code", "subtype_code",
                           "flow_snap_weight", "flow_uid_hash", "first_ts_us",
                           "pkt_idx", "split_code")}
    for p in paths:
        fname = Path(p).name
        modern_role = None
        if MODERN_DATASET_ID in fname:
            modern_role = (SPLIT_TEST if "heldout_eval" in fname
                           else ("train_pool" if "train_pool" in fname
                                 else None))
        for b in _shard_batches(p, cols):
            d = b.to_pydict()
            keep_idx = []
            for i, (did, fam, stage) in enumerate(zip(
                    d["dataset_id"], d["y_family"], d["eval_stage"])):
                k = (did, int(fam), int(stage))
                frac, n = keep_frac[k]
                j = seen.get(k, 0)
                seen[k] = j + 1
                stride = max(1, int(round(1.0 / frac))) if frac < 1 else 1
                if j % stride != 0:
                    continue
                thr = cell_thr.get((did, int(fam)), 10000)
                if thr < 10000:
                    h = _uid_hash(d["flow_uid"][i], uid_cache)
                    if int(h) % 10000 >= thr:
                        continue
                keep_idx.append(i)
            if not keep_idx:
                continue
            for c in FEATS:
                chunks[c].append(np.asarray(d[c], dtype=np.int32)[keep_idx])
            for c in ("y_bin", "y_family", "eval_stage", "is_short_flow"):
                meta[c].append(np.asarray(d[c], dtype=np.int8)[keep_idx])
            meta["flow_snap_weight"].append(
                np.asarray(d["flow_snap_weight"], dtype=np.float32)[keep_idx])
            hashes, dcode, scode, splcode = [], [], [], []
            for i in keep_idx:
                did = d["dataset_id"][i]
                if did not in ds_id:
                    ds_id[did] = len(datasets)
                    datasets.append(did)
                sub = d["y_subtype"][i]
                if sub not in sub_id:
                    sub_id[sub] = len(subtypes)
                    subtypes.append(sub)
                h = _uid_hash(d["flow_uid"][i], uid_cache)
                hashes.append(h)
                dcode.append(ds_id[did])
                scode.append(sub_id[sub])
                if did == MODERN_DATASET_ID and modern_role is not None:
                    if modern_role == SPLIT_TEST:
                        splcode.append(SPLIT_TEST)
                    else:  # train_pool: 80/20 train/cal by flow hash
                        splcode.append(SPLIT_TRAIN if int(h) % 5 else SPLIT_CAL)
                else:
                    splcode.append(SPLIT_UNROUTED)
            meta["flow_uid_hash"].append(np.asarray(hashes, dtype=np.uint64))
            meta["dataset_code"].append(np.asarray(dcode, dtype=np.int16))
            meta["subtype_code"].append(np.asarray(scode, dtype=np.int16))
            meta["split_code"].append(np.asarray(splcode, dtype=np.int8))
            meta["first_ts_us"].append(
                np.asarray(d["first_ts_us"], dtype=np.int64)[keep_idx])
            meta["pkt_idx"].append(
                np.asarray(d["pkt_idx"], dtype=np.int32)[keep_idx])
    X = np.empty((sum(len(c) for c in chunks["f0"]), 30), dtype=np.int32)
    for j, c in enumerate(FEATS):
        X[:, j] = np.concatenate(chunks[c]) if chunks[c] else np.zeros(0, np.int32)
    cat = {c: (np.concatenate(v) if v else np.zeros(0, np.int8))
           for c, v in meta.items() if c in ("y_bin", "y_family", "eval_stage",
                                            "is_short_flow")}
    corpus = TypedCorpus(
        X, cat["y_bin"], cat["y_family"], cat["eval_stage"],
        cat["is_short_flow"],
        np.concatenate(meta["split_code"]) if meta["split_code"] else np.zeros(0, np.int8),
        np.concatenate(meta["dataset_code"]) if meta["dataset_code"] else np.zeros(0, np.int16),
        np.concatenate(meta["subtype_code"]) if meta["subtype_code"] else np.zeros(0, np.int16),
        np.concatenate(meta["flow_snap_weight"]) if meta["flow_snap_weight"] else np.zeros(0, np.float32),
        np.concatenate(meta["flow_uid_hash"]) if meta["flow_uid_hash"] else np.zeros(0, np.uint64),
        datasets, subtypes, ["train", "cal", "golden_benign", "test"],
        first_ts_us=(np.concatenate(meta["first_ts_us"])
                     if meta["first_ts_us"] else np.zeros(0, np.int64)),
        pkt_idx=(np.concatenate(meta["pkt_idx"])
                 if meta["pkt_idx"] else np.zeros(0, np.int32)))
    gc.collect()
    return corpus


def rss_mb():
    try:
        with open("/proc/self/status") as f:
            for ln in f:
                if ln.startswith("VmRSS"):
                    return round(int(ln.split()[1]) / 1024.0, 1)
    except OSError:
        pass
    return 0.0
