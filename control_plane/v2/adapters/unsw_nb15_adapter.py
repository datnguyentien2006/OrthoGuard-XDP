#!/usr/bin/env python3
"""UNSW-NB15 label adapter.

Joins og-extract-v2 flows against NUSW-NB15_GT.csv (the official attack
event list) by canonical bidirectional 5-tuple + interval overlap
[Stime - tol, Ltime + tol] (default tol = 5 s). Flows that match no
attack event are labeled BENIGN, per the official GT specification in
which the GT file enumerates attack events only.

Only labels are attached; features come from the extractor.
"""
import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402

DEFAULT_COLS = {
    "category": "Attack", "start": "Start time", "end": "Last time",
    "src_ip": "Source IP", "src_port": "Source Port",
    "dst_ip": "Destination IP", "dst_port": "Destination Port",
    "proto": "Protocol",
}


def _proto(v):
    s = str(v).strip()
    if s.isdigit():
        return int(s)
    return {"tcp": 6, "udp": 17}.get(s.lower())


class UnswLabeler:
    def __init__(self, gt_csv, cols=None, tol_sec=5.0):
        self.cols = dict(DEFAULT_COLS, **(cols or {}))
        self.tol_us = int(tol_sec * 1e6)
        self.index = common.IntervalIndex()
        self.stats = Counter()
        self._load(gt_csv)
        self.index.finalize()

    def _load(self, gt_csv):
        with open(gt_csv, "r", encoding="utf-8", errors="replace") as f:
            rd = csv.DictReader(f)
            hdr = {common.norm_header(h): h for h in rd.fieldnames or []}

            def cell(row, name):
                h = hdr.get(common.norm_header(name))
                return row.get(h) if h else None

            for row in rd:
                self.stats["gt_rows"] += 1
                cat = str(cell(row, self.cols["category"]) or "").strip()
                mapped = schema_v2.map_unsw(cat)
                if mapped is None:
                    self.stats["gt_rows_unmapped"] += 1
                    continue
                start = common.parse_ts_seconds(cell(row, self.cols["start"]))
                end = common.parse_ts_seconds(cell(row, self.cols["end"]))
                proto = _proto(cell(row, self.cols["proto"]))
                if start is None or proto is None:
                    self.stats["gt_rows_bad_ts_or_proto"] += 1
                    continue
                if end is None or end < start:
                    end = start
                key = common.canonical_key(
                    cell(row, self.cols["src_ip"]),
                    int(float(cell(row, self.cols["src_port"]) or 0)),
                    cell(row, self.cols["dst_ip"]),
                    int(float(cell(row, self.cols["dst_port"]) or 0)), proto)
                self.index.add(key, int(start * 1e6), int(end * 1e6),
                               (mapped, cat))
                self.stats["gt_intervals"] += 1

    def __call__(self, r):
        self.stats["flow_rows"] += 1
        key = common.canonical_key(r["src_ip"], r["src_port"],
                                   r["dst_ip"], r["dst_port"], r["proto"])
        hit = self.index.lookup(key, r["first_ts_us"], self.tol_us)
        if hit is None:
            self.stats["flow_rows_unmatched_benign"] += 1
            return 0, schema_v2.BENIGN, "unsw_benign"
        (y_bin, y_family), cat = hit
        self.stats["flow_rows_matched"] += 1
        sub = "unsw_" + ("_".join(schema_v2.norm_tokens(cat)) or "attack")
        return y_bin, y_family, sub

    def coverage(self):
        return dict(self.stats)


def build(pcap, dataset_id, out_dir, gt_csv, extractor=None, max_snaps=8,
          tol_sec=5.0, cols=None, max_rows_per_file=0):
    labeler = UnswLabeler(gt_csv, cols=cols, tol_sec=tol_sec)
    extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
    stats = common.build_shard(
        pcap, dataset_id, out_dir, labeler, extractor=extractor,
        extra_args=extra, max_rows_per_file=max_rows_per_file)
    stats["join"] = labeler.coverage()
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    common.add_common_args(ap)
    ap.add_argument("--gt", required=True, help="NUSW-NB15_GT.csv")
    ap.add_argument("--ts-tolerance-sec", type=float, default=5.0)
    ap.add_argument("--col", action="append", default=[],
                    metavar="NAME=DEFAULT_COL")
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    cols = {}
    for spec in a.col:
        k, _, v = spec.partition("=")
        cols[k] = v
    st = build(a.pcap, a.dataset_id, a.out_dir, a.gt,
               extractor=a.extractor, max_snaps=a.max_snaps_per_flow,
               tol_sec=a.ts_tolerance_sec, cols=cols,
               max_rows_per_file=a.max_rows_per_file)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
