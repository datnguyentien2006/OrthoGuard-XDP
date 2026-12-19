#!/usr/bin/env python3
"""CIC-IDS2017 / CSE-CIC-IDS2018 / CIC-DDoS2019 label adapter.

Joins og-extract-v2 flows against the official (or corrected) CIC
ground-truth CSV by canonical bidirectional 5-tuple + timestamp window.
CIC-IDS2017 CSV timestamps are in ADT (UTC-3) while the PCAPs are UTC:
pass --tz-offset-sec 10800 to shift the CSV into UTC (default 0).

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
    "src_ip": "Source IP", "dst_ip": "Destination IP",
    "src_port": "Source Port", "dst_port": "Destination Port",
    "proto": "Protocol", "ts": "Timestamp",
    "duration_us": "Flow Duration", "label": "Label",
}


def _proto(v):
    s = str(v).strip()
    if s.isdigit():
        return int(s)
    return {"tcp": 6, "udp": 17}.get(s.lower())


class CicLabeler:
    """Interval index keyed by canonical 5-tuple; callable label_fn."""

    def __init__(self, gt_csv, cols=None, tz_offset_sec=0, tol_sec=120.0):
        self.cols = dict(DEFAULT_COLS, **(cols or {}))
        self.tol_us = int(tol_sec * 1e6)
        self.index = common.IntervalIndex()
        self.stats = Counter()
        self._load(gt_csv, tz_offset_sec)
        self.index.finalize()

    def _load(self, gt_csv, tz):
        with open(gt_csv, "r", encoding="utf-8", errors="replace") as f:
            rd = csv.DictReader(f)
            hdr = {common.norm_header(h): h for h in rd.fieldnames or []}

            def cell(row, name):
                h = hdr.get(common.norm_header(name))
                return row.get(h) if h else None

            for row in rd:
                self.stats["gt_rows"] += 1
                mapped = schema_v2.map_cic(cell(row, self.cols["label"]))
                raw = str(cell(row, self.cols["label"]) or "").strip()
                if mapped is None:
                    self.stats["gt_rows_unmapped"] += 1
                    continue
                ts = common.parse_ts_seconds(cell(row, self.cols["ts"]))
                proto = _proto(cell(row, self.cols["proto"]))
                if ts is None or proto is None:
                    self.stats["gt_rows_bad_ts_or_proto"] += 1
                    continue
                start_us = int((ts + tz) * 1e6)
                dur = cell(row, self.cols["duration_us"]) or "0"
                try:
                    dur_us = int(float(dur))
                except ValueError:
                    dur_us = 0
                key = common.canonical_key(
                    cell(row, self.cols["src_ip"]),
                    int(cell(row, self.cols["src_port"]) or 0),
                    cell(row, self.cols["dst_ip"]),
                    int(cell(row, self.cols["dst_port"]) or 0), proto)
                self.index.add(key, start_us, start_us + dur_us,
                               (mapped, raw))
                self.stats["gt_intervals"] += 1

    def __call__(self, r):
        self.stats["flow_rows"] += 1
        key = common.canonical_key(r["src_ip"], r["src_port"],
                                   r["dst_ip"], r["dst_port"], r["proto"])
        hit = self.index.lookup(key, r["first_ts_us"], self.tol_us)
        if hit is None:
            self.stats["flow_rows_unjoined"] += 1
            return None
        (y_bin, y_family), raw = hit
        self.stats["flow_rows_joined"] += 1
        tokens = "_".join(schema_v2.norm_tokens(raw))
        sub = "cic_" + (tokens or "unknown")
        return y_bin, y_family, sub

    def coverage(self):
        n = max(1, self.stats["flow_rows"])
        return {
            "flow_rows": self.stats["flow_rows"],
            "flow_rows_joined": self.stats["flow_rows_joined"],
            "flow_rows_unjoined_dropped": self.stats["flow_rows_unjoined"],
            "join_coverage_pct": round(
                100.0 * self.stats["flow_rows_joined"] / n, 3),
            "gt_rows": self.stats["gt_rows"],
            "gt_rows_unmapped": self.stats["gt_rows_unmapped"],
            "gt_rows_bad_ts_or_proto": self.stats["gt_rows_bad_ts_or_proto"],
        }


def build(pcap, dataset_id, out_dir, gt_csv, extractor=None, max_snaps=8,
          tz_offset_sec=0, tol_sec=120.0, cols=None, max_rows_per_file=0):
    labeler = CicLabeler(gt_csv, cols=cols, tz_offset_sec=tz_offset_sec,
                         tol_sec=tol_sec)
    extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
    stats = common.build_shard(
        pcap, dataset_id, out_dir, labeler, extractor=extractor,
        extra_args=extra, max_rows_per_file=max_rows_per_file)
    stats["join"] = labeler.coverage()
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    common.add_common_args(ap)
    ap.add_argument("--labels", required=True, help="CIC ground-truth CSV")
    ap.add_argument("--tz-offset-sec", type=int, default=0)
    ap.add_argument("--ts-tolerance-sec", type=float, default=120.0)
    ap.add_argument("--col", action="append", default=[],
                    metavar="NAME=DEFAULT_COL")
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    cols = {}
    for spec in a.col:
        k, _, v = spec.partition("=")
        cols[k] = v
    st = build(a.pcap, a.dataset_id, a.out_dir, a.labels,
               extractor=a.extractor, max_snaps=a.max_snaps_per_flow,
               tz_offset_sec=a.tz_offset_sec, tol_sec=a.ts_tolerance_sec,
               cols=cols, max_rows_per_file=a.max_rows_per_file)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
