#!/usr/bin/env python3
"""Zeek conn.log.labeled adapter (IoT-23 / CTU-SME captures).

Joins og-extract-v2 flows against Zeek conn.log.labeled entries by
canonical bidirectional 5-tuple + [ts, ts + duration] interval with a
small tolerance. The final two TSV columns are the IoT-23 label and
detailed label (Benign/Malicious + e.g. PartOfAHorizontalPortScan,
DDoS, C&C, Okiru).

Optimized for 200 MB+ logs: packed-bytes 5-tuple keys, intervals in
array('q') (24 B each instead of a Python tuple), integer-encoded
labels with a uint16 subtype table, and an optional --min-ts/--max-ts
window that skips out-of-range rows immediately. Labels only; features
come from the extractor.
"""
import argparse
import json
import socket
import sys
from array import array
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402

FAMILY_SHIFT = 20


def map_zeek(detailed, label):
    """(y_bin, y_family) from the IoT-23 label columns."""
    lab = (label or "").strip().lower()
    det = (detailed or "").strip().lower()
    if lab in ("benign", "-", ""):
        return 0, schema_v2.BENIGN
    if "ddos" in det:
        return 1, schema_v2.AVAILABILITY_DOS
    if "scan" in det:
        return 1, schema_v2.INTEGRITY_SCAN_ABUSE
    if "filetdownload" in det or "download" in det:
        return 1, schema_v2.CONFIDENTIALITY_EXFIL_C2
    return 1, schema_v2.CONFIDENTIALITY_EXFIL_C2  # C&C / botnet default


def _proto(v):
    s = str(v).strip().lower()
    if s.isdigit():
        return int(s)
    return {"tcp": 6, "udp": 17}.get(s)


def _ipb(s):
    s = str(s)
    b = _IP_CACHE.get(s)
    if b is None:
        b = socket.inet_pton(
            socket.AF_INET6 if ":" in s else socket.AF_INET, s)
        if len(_IP_CACHE) < 2000000:
            _IP_CACHE[s] = b
    return b


_IP_CACHE = {}


def compact_key(src, sp, dst, dp, proto):
    """Direction-independent 5-tuple with packed IP bytes."""
    a, b = sorted([(_ipb(src), int(sp)), (_ipb(dst), int(dp))])
    return (a[0], a[1], b[0], b[1], int(proto))


class ZeekLabeler:
    def __init__(self, log_path, tol_sec=5.0, min_ts=None, max_ts=None):
        self.tol_us = int(tol_sec * 1e6)
        self.min_us = None if min_ts is None else int(min_ts * 1e6)
        self.max_us = None if max_ts is None else int(max_ts * 1e6)
        self.index = {}          # key -> array('q') of [start, end, code]
        self.subtype_names = []
        self._subtype_ids = {}
        self._code_cache = {}
        self.stats = Counter()
        self._load(log_path)
        self._finalize()

    def _code(self, y_bin, y_family, detailed):
        key = (y_family, detailed)
        code = self._code_cache.get(key)
        if code is not None:
            return code
        name = (detailed or "").strip()
        sid = self._subtype_ids.get(name)
        if sid is None:
            sid = len(self.subtype_names)
            self._subtype_ids[name] = sid
            self.subtype_names.append(name)
        code = (int(y_family) << FAMILY_SHIFT) | sid
        self._code_cache[key] = code
        return code

    def _add(self, key, start, end, code):
        arr = self.index.get(key)
        if arr is None:
            self.index[key] = arr = array("q")
        arr.extend((start, end, code))

    def _load(self, log_path):
        fields = None
        col = None
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                    col = {name: i for i, name in enumerate(fields)}
                    continue
                if line.startswith("#") or not line.strip():
                    continue
                st = self.stats
                st["log_rows"] += 1
                try:
                    parts = line.rstrip("\n").split("\t")
                    if col is not None and len(parts) == len(fields):
                        ts = float(parts[col["ts"]])
                        dur = float(parts[col["duration"]] or 0) if "duration" in col else 0.0
                        src, sp = parts[col["id.orig_h"]], parts[col["id.orig_p"]]
                        dst, dp = parts[col["id.resp_h"]], parts[col["id.resp_p"]]
                        proto = parts[col["proto"]] if "proto" in col else None
                        label, detailed = parts[-2], parts[-1]
                    else:
                        ts, dur, proto = float(parts[0]), float(parts[8] or 0), parts[6]
                        src, sp, dst, dp = parts[2], parts[3], parts[4], parts[5]
                        label, detailed = parts[-2], parts[-1]
                except (ValueError, KeyError, IndexError):
                    self.stats["log_rows_bad"] += 1
                    continue
                p = _proto(proto)
                if p is None or ts != ts:
                    self.stats["log_rows_bad"] += 1
                    continue
                start = int(ts * 1e6)
                if self.min_us is not None and start < self.min_us:
                    self.stats["log_rows_out_of_window"] += 1
                    continue
                if self.max_us is not None and start > self.max_us:
                    self.stats["log_rows_out_of_window"] += 1
                    continue
                y_bin, y_fam = map_zeek(detailed, label)
                code = self._code(y_bin, y_fam, detailed)
                try:
                    key = compact_key(src, int(float(sp)), dst, int(float(dp)), p)
                except (ValueError, OSError):
                    self.stats["log_rows_bad"] += 1
                    continue
                self._add(key, start, start + int(dur * 1e6), code)
                self.stats["log_intervals"] += 1

    def _finalize(self):
        for k, arr in self.index.items():
            if len(arr) > 3:
                triples = sorted(zip(arr[0::3], arr[1::3], arr[2::3]))
                n = array("q")
                for s, e, c in triples:
                    n.extend((s, e, c))
                self.index[k] = n

    def lookup(self, key, ts_us):
        arr = self.index.get(key)
        if not arr:
            return None
        tol = self.tol_us
        for i in range(0, len(arr), 3):
            start, end = arr[i], arr[i + 1]
            if start - tol > ts_us:
                break  # sorted by start
            if ts_us >= start - tol and ts_us <= end + tol:
                return arr[i + 2]
        return None

    def __call__(self, r):
        self.stats["flow_rows"] += 1
        try:
            key = compact_key(r["src_ip"], r["src_port"],
                              r["dst_ip"], r["dst_port"], r["proto"])
        except (ValueError, OSError):
            self.stats["flow_rows_unjoined"] += 1
            return None
        code = self.lookup(key, r["first_ts_us"])
        if code is None:
            self.stats["flow_rows_unjoined"] += 1
            return None
        self.stats["flow_rows_joined"] += 1
        y_family, sid = code >> FAMILY_SHIFT, code & ((1 << FAMILY_SHIFT) - 1)
        y_bin = 0 if y_family == schema_v2.BENIGN else 1
        detailed = self.subtype_names[sid]
        tokens = "_".join(schema_v2.norm_tokens(detailed))
        sub = "zeek_" + (tokens or ("benign" if y_bin == 0 else "attack"))
        return y_bin, y_family, sub

    def coverage(self):
        n = max(1, self.stats["flow_rows"])
        return dict(self.stats,
                    join_coverage_pct=round(
                        100.0 * self.stats["flow_rows_joined"] / n, 3))


def build(pcap, dataset_id, out_dir, log_path, extractor=None, max_snaps=8,
          tol_sec=5.0, max_rows_per_file=0, min_ts=None, max_ts=None):
    labeler = ZeekLabeler(log_path, tol_sec=tol_sec, min_ts=min_ts,
                          max_ts=max_ts)
    extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
    stats = common.build_shard(
        pcap, dataset_id, out_dir, labeler, extractor=extractor,
        extra_args=extra, max_rows_per_file=max_rows_per_file)
    stats["join"] = labeler.coverage()
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    common.add_common_args(ap)
    ap.add_argument("--labels", required=True, help="conn.log.labeled")
    ap.add_argument("--ts-tolerance-sec", type=float, default=5.0)
    ap.add_argument("--min-ts", type=float, default=None)
    ap.add_argument("--max-ts", type=float, default=None)
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    st = build(a.pcap, a.dataset_id, a.out_dir, a.labels,
               extractor=a.extractor, max_snaps=a.max_snaps_per_flow,
               tol_sec=a.ts_tolerance_sec, max_rows_per_file=a.max_rows_per_file,
               min_ts=a.min_ts, max_ts=a.max_ts)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
