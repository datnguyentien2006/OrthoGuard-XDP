#!/usr/bin/env python3
"""Shared adapter machinery: extractor streaming, joins, shard writing.

Adapters only decide labels. Every f0..f29 value in a shard was
produced by tools/og_extract_v2/og-extract-v2 from a raw PCAP stream.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import parquet_io, schema_v2  # noqa: E402

DEFAULT_EXTRACTOR = str(REPO / "tools" / "og_extract_v2" / "og-extract-v2")


def canonical_key(src_ip, sport, dst_ip, dport, proto):
    """Direction-independent 5-tuple: sorted endpoints + protocol."""
    a, b = sorted([(str(src_ip), int(sport)), (str(dst_ip), int(dport))])
    return (a[0], a[1], b[0], b[1], int(proto))


def parse_ts_seconds(text):
    """Best-effort timestamp -> epoch seconds (float), or None.

    Accepts epoch numbers and the common GT CSV spellings. Ambiguous
    day/month strings are read day-first (CIC-IDS2017 convention);
    adapters that need another convention pass an explicit tz/offset.
    """
    from datetime import datetime, timezone

    if text is None:
        return None
    s = str(text).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    fmts = ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M",
            "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f",
            "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M")
    for fmt in fmts:
        try:
            return datetime.strptime(s, fmt).replace(
                tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def norm_header(name):
    return " ".join(str(name).replace("_", " ").split()).lower()


def add_common_args(ap, dataset_id_default=None):
    ap.add_argument("--pcap", required=True,
                    help="raw capture (.pcap/.pcapng[.gz|.zst])")
    if dataset_id_default is None:
        ap.add_argument("--dataset-id", required=True)
    else:
        ap.add_argument("--dataset-id", default=dataset_id_default)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--extractor", default=DEFAULT_EXTRACTOR)
    ap.add_argument("--max-snaps-per-flow", type=int, default=8,
                    help="0 = unlimited")
    ap.add_argument("--max-rows-per-file", type=int, default=0)
    ap.add_argument("--keep-csv", action="store_true")


class IntervalIndex:
    """5-tuple key -> sorted [start, end] intervals with payloads."""

    def __init__(self):
        self._by_key = {}

    def add(self, key, start_us, end_us, payload):
        if end_us < start_us:
            start_us, end_us = end_us, start_us
        self._by_key.setdefault(key, []).append((start_us, end_us, payload))

    def finalize(self):
        for ivs in self._by_key.values():
            ivs.sort(key=lambda x: x[0])

    def lookup(self, key, ts_us, tol_us):
        """First interval overlapping [ts-tol, ts+tol] (start order)."""
        for start, end, payload in self._by_key.get(key, ()):
            if ts_us >= start - tol_us and ts_us <= end + tol_us:
                return payload
        return None

    def __len__(self):
        return len(self._by_key)


class ShardStats:
    def __init__(self, dataset_id, capture_file):
        self.data = {
            "dataset_id": dataset_id,
            "capture_file": capture_file,
            "extractor_rows": 0,
            "rows_written": 0,
            "rows_dropped_unlabeled": 0,
            "flows": 0,
            "unique_flow_uids": set(),
            "stages": {},
            "families": {},
            "parquet_files": [],
            "parquet_bytes": 0,
        }

    def add_row(self, row):
        d = self.data
        d["rows_written"] += 1
        d["unique_flow_uids"].add(row["flow_uid"])
        st = str(row["eval_stage"])
        d["stages"][st] = d["stages"].get(st, 0) + 1
        fam = str(row["y_family"])
        d["families"][fam] = d["families"].get(fam, 0) + 1

    def finish(self, writer_stats):
        d = self.data
        d["flows"] = len(d["unique_flow_uids"])
        del d["unique_flow_uids"]
        d["parquet_files"] = writer_stats["files"]
        d["parquet_bytes"] = writer_stats["parquet_bytes"]
        return d


def shard_from_csv(csv_path, dataset_id, capture_file, out_dir, label_fn,
                   max_rows_per_file=0, chunk_rows=parquet_io.CHUNK_ROWS):
    """Label an existing extractor CSV and write ZSTD Parquet shards."""
    stats = ShardStats(dataset_id, capture_file)
    counts = parquet_io.count_flow_snaps(csv_path)
    stats.data["extractor_rows"] = sum(counts.values())
    writer = parquet_io.ShardWriter(
        out_dir, dataset_id, capture_file, chunk_rows=chunk_rows,
        max_rows_per_file=max_rows_per_file)
    try:
        for r in parquet_io.iter_rows(csv_path):
            label = label_fn(r)
            if label is None:
                stats.data["rows_dropped_unlabeled"] += 1
                continue
            row = parquet_io.make_row(r, dataset_id, capture_file, counts,
                                      label)
            stats.add_row(row)
            writer.write(row)
    finally:
        wstats = writer.close()
    return stats.finish(wstats)


def build_shard(pcap, dataset_id, out_dir, label_fn, extractor=None,
                extra_args=(), max_rows_per_file=0, keep_csv=False,
                capture_file=None, chunk_rows=parquet_io.CHUNK_ROWS,
                timeout_s=None):
    """Extract one capture and write labeled shards via label_fn(row).

    label_fn returns (y_bin, y_family, y_subtype) or None to drop.
    timeout_s bounds the extractor subprocess (hard wall clock).
    """
    extractor = extractor or DEFAULT_EXTRACTOR
    capture = capture_file or Path(pcap).name
    csv_path = parquet_io.temp_csv()
    try:
        ext = parquet_io.stream_extract(pcap, csv_path, extractor, extra_args,
                                        timeout_s=timeout_s)
        stats = shard_from_csv(csv_path, dataset_id, capture, out_dir,
                               label_fn, max_rows_per_file=max_rows_per_file,
                               chunk_rows=chunk_rows)
        stats["extractor_rows"] = ext["rows"]
        stats["timed_out"] = ext["timed_out"]
    finally:
        if keep_csv:
            print("csv kept: %s" % csv_path, file=sys.stderr)
        else:
            try:
                Path(csv_path).unlink()
            except OSError:
                pass
    return stats


def check_feature_lock():
    """Hard ABI lock check used by every adapter entry point."""
    from control_plane.v2.abi_v2 import check as abi_check

    ok = abi_check()
    if ok != 0:
        raise schema_v2.SchemaError("ABI v2 check failed; refusing to write shards")
