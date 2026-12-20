#!/usr/bin/env python3
"""Streaming PCAP -> extractor CSV -> labeled Parquet shard plumbing.

Zero pandas: pyarrow is used write-chunk-at-a-time (100k rows per chunk,
250k-row row groups, ZSTD) so a 10M-row capture never materializes in
Python memory.  All metadata (flow_uid, host pair hash, snapshot weight)
is derived here; adapters only supply labels.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402

CHUNK_ROWS = 100000
ROW_GROUP_ROWS = 250000


def host_pair_hash(src_ip, dst_ip):
    """SHA-256 prefix of the sorted endpoint pair (anonymized host id)."""
    pair = "|".join(sorted([str(src_ip), str(dst_ip)]))
    return hashlib.sha256(pair.encode("utf-8")).hexdigest()[:16]


def extractor_cmd(pcap, extractor):
    """(decompressor argv or None, extractor argv) for pcap[.gz|.zst]."""
    p = str(pcap)
    if p.endswith(".gz"):
        return ["gzip", "-dc", p], [extractor, "-i", "-"]
    if p.endswith(".zst"):
        return ["zstd", "-dc", p], [extractor, "-i", "-"]
    return None, [extractor, "-i", p]


def stream_extract(pcap, csv_out, extractor, extra_args=(), timeout_s=None):
    """Run og-extract-v2 on one capture, tee CSV to csv_out.

    timeout_s bounds the extractor subprocess (killed on expiry).
    Returns {"rows": n, "csv_bytes": n, "timed_out": bool}.
    """
    decomp, ext = extractor_cmd(pcap, extractor)
    ext = ext + list(extra_args)
    rows = 0
    timed_out = False
    with open(csv_out, "wb") as out:
        dec = subprocess.Popen(decomp, stdout=subprocess.PIPE) if decomp else None
        try:
            proc = subprocess.Popen(
                ext, stdin=dec.stdout if dec else None, stdout=out,
                stderr=subprocess.PIPE)
        finally:
            if dec and dec.stdout:
                dec.stdout.close()
        try:
            _, err = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
            timed_out = True
        if dec:
            dec.terminate()
            dec.wait()
        if proc.returncode != 0 and not timed_out:
            raise RuntimeError("extractor failed rc=%d: %s"
                               % (proc.returncode, err.decode("utf-8", "replace")[-800:]))
    with open(csv_out, "rb") as f:
        for _ in f:
            rows += 1
    return {"rows": max(0, rows - 1), "csv_bytes": os.path.getsize(csv_out),
            "timed_out": timed_out}


HEADER = None


def _header():
    global HEADER
    if HEADER is None:
        cols = ["source_tag", "label", "flow_id", "src_ip", "dst_ip",
                "src_port", "dst_port", "proto", "first_ts_us", "snap_ts_us",
                "pkt_idx", "eval_stage", "is_short_flow"]
        cols += schema_v2.FEATURE_COLUMNS
        HEADER = cols
    return HEADER


def iter_rows(csv_path):
    """Yield extractor CSV rows as dicts (str metadata, int numerics)."""
    cols = _header()
    with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
        head = f.readline().rstrip("\n").split(",")
        if head != cols:
            raise RuntimeError("unexpected extractor CSV header: %s" % head[:5])
        for line in f:
            parts = line.rstrip("\n").split(",")
            if len(parts) != len(cols):
                continue
            r = dict(zip(cols, parts))
            for k in ("flow_id", "src_port", "dst_port", "proto",
                      "first_ts_us", "snap_ts_us", "pkt_idx", "eval_stage"):
                r[k] = int(r[k])
            for k in schema_v2.FEATURE_COLUMNS:
                r[k] = int(r[k])
            yield r


def count_flow_snaps(csv_path):
    counts = {}
    for r in iter_rows(csv_path):
        fid = r["flow_id"]
        counts[fid] = counts.get(fid, 0) + 1
    return counts


def make_row(r, dataset_id, capture_file, counts, label):
    """Extractor row + metadata + labels -> one shard row dict."""
    y_bin, y_family, y_subtype = label
    stage = r["eval_stage"]
    row = {
        "abi_sha256": schema_v2.ABI_SHA256,
        "dataset_id": dataset_id,
        "capture_file": capture_file,
        "flow_uid": "%s:%s:%d" % (dataset_id, capture_file, r["flow_id"]),
        "host_pair_hash": host_pair_hash(r["src_ip"], r["dst_ip"]),
        "proto": r["proto"],
        "first_ts_us": r["first_ts_us"],
        "snap_ts_us": r["snap_ts_us"],
        "pkt_idx": r["pkt_idx"],
        "eval_stage": stage,
        "is_short_flow": 1 if stage in schema_v2.EVAL_STAGE_SHORT else 0,
        "flow_snap_weight": float(1.0 / counts.get(r["flow_id"], 1)),
        "y_bin": y_bin,
        "y_family": y_family,
        "y_subtype": y_subtype,
    }
    for c in schema_v2.FEATURE_COLUMNS:
        row[c] = r[c]
    return row


class ShardWriter:
    """Chunked ZSTD Parquet writer (bounded memory, 250k-row row groups)."""

    def __init__(self, out_dir, dataset_id, capture_file,
                 chunk_rows=CHUNK_ROWS, row_group_rows=ROW_GROUP_ROWS,
                 max_rows_per_file=0):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.dataset_id = dataset_id
        self.capture_file = capture_file
        self.chunk_rows = chunk_rows
        self.row_group_rows = row_group_rows
        self.max_rows_per_file = max_rows_per_file
        self.buf = []
        self.files = []
        self.rows = 0
        self._writer = None
        self._part = 0
        self._part_rows = 0
        self._schema = schema_v2.parquet_schema()

    def _open(self):
        import pyarrow.parquet as pq

        stem = Path(self.capture_file).stem.replace(".", "_")[:60]
        path = self.out_dir / ("%s__%s__%05d.parquet"
                               % (self.dataset_id, stem, self._part))
        self._writer = pq.ParquetWriter(
            path, self._schema, compression="zstd",
            use_dictionary=True)
        self.files.append(str(path))
        self._part += 1
        self._part_rows = 0

    def _flush_chunk(self):
        import pyarrow as pa

        if not self.buf:
            return
        if self._writer is None:
            self._open()
        cols = {name: [r[name] for r in self.buf]
                for name in schema_v2.ALL_COLUMNS}
        arrays = [pa.array(cols[field.name], type=field.type)
                  for field in self._schema]
        table = pa.Table.from_arrays(arrays, schema=self._schema)
        self._writer.write_table(table, row_group_size=self.row_group_rows)
        self.rows += len(self.buf)
        self._part_rows += len(self.buf)
        self.buf = []
        if self.max_rows_per_file and self._part_rows >= self.max_rows_per_file:
            self._writer.close()
            self._writer = None

    def write(self, row):
        self.buf.append(row)
        if len(self.buf) >= self.chunk_rows:
            self._flush_chunk()

    def close(self):
        self._flush_chunk()
        if self._writer is not None:
            self._writer.close()
            self._writer = None
        sizes = [os.path.getsize(p) for p in self.files]
        return {"files": self.files, "rows": self.rows,
                "parquet_bytes": sum(sizes)}


def read_shard_batches(path, columns=None, batch_size=65536):
    import pyarrow.parquet as pq

    pf = pq.ParquetFile(path)
    yield from pf.iter_batches(batch_size=batch_size, columns=columns)


def read_shard_table(path, columns=None):
    import pyarrow.parquet as pq

    return pq.read_table(path, columns=columns)


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def temp_csv(prefix="og_v2_extract_"):
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=".csv")
    os.close(fd)
    return path
