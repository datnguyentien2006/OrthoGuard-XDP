#!/usr/bin/env python3
"""Zeek conn.log.labeled adapter (IoT-23 / CTU-SME captures).

Joins og-extract-v2 flows against Zeek conn.log.labeled entries by
canonical bidirectional 5-tuple + [ts, ts + duration] interval with a
small tolerance. The final two TSV columns are the IoT-23 label and
detailed label (Benign/Malicious + e.g. PartOfAHorizontalPortScan,
DDoS, C&C, Okiru). Labels only; features come from the extractor.
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402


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


class ZeekLabeler:
    def __init__(self, log_path, tol_sec=5.0):
        self.tol_us = int(tol_sec * 1e6)
        self.index = common.IntervalIndex()
        self.stats = Counter()
        self._load(log_path)
        self.index.finalize()

    def _load(self, log_path):
        fields = None
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                    continue
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.rstrip("\n").split("\t")
                if fields and len(parts) == len(fields):
                    row = dict(zip(fields, parts))
                else:
                    row = None
                self.stats["log_rows"] += 1
                try:
                    if row:
                        ts = float(row.get("ts", "nan"))
                        dur = float(row.get("duration", "0") or 0)
                        src, sp = row["id.orig_h"], row["id.orig_p"]
                        dst, dp = row["id.resp_h"], row["id.resp_p"]
                        proto = row.get("proto")
                        label, detailed = (parts[-2], parts[-1])
                    else:
                        ts, dur, proto = (float(parts[0]),
                                          float(parts[8] or 0), parts[6])
                        src, sp, dst, dp = parts[2], parts[3], parts[4], parts[5]
                        label, detailed = parts[-2], parts[-1]
                except (ValueError, KeyError, IndexError):
                    self.stats["log_rows_bad"] += 1
                    continue
                p = _proto(proto)
                if p is None or ts != ts:
                    self.stats["log_rows_bad"] += 1
                    continue
                m = map_zeek(detailed, label)
                key = common.canonical_key(src, int(float(sp)), dst,
                                           int(float(dp)), p)
                start = int(ts * 1e6)
                self.index.add(key, start, start + int(dur * 1e6),
                               (m, detailed))
                self.stats["log_intervals"] += 1

    def __call__(self, r):
        self.stats["flow_rows"] += 1
        key = common.canonical_key(r["src_ip"], r["src_port"],
                                   r["dst_ip"], r["dst_port"], r["proto"])
        hit = self.index.lookup(key, r["first_ts_us"], self.tol_us)
        if hit is None:
            self.stats["flow_rows_unjoined"] += 1
            return None
        (y_bin, y_family), detailed = hit
        self.stats["flow_rows_joined"] += 1
        tokens = "_".join(schema_v2.norm_tokens(detailed))
        sub = "zeek_" + (tokens or ("benign" if y_bin == 0 else "attack"))
        return y_bin, y_family, sub

    def coverage(self):
        n = max(1, self.stats["flow_rows"])
        return dict(self.stats,
                    join_coverage_pct=round(
                        100.0 * self.stats["flow_rows_joined"] / n, 3))


def build(pcap, dataset_id, out_dir, log_path, extractor=None, max_snaps=8,
          tol_sec=5.0, max_rows_per_file=0):
    labeler = ZeekLabeler(log_path, tol_sec=tol_sec)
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
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    st = build(a.pcap, a.dataset_id, a.out_dir, a.labels,
               extractor=a.extractor, max_snaps=a.max_snaps_per_flow,
               tol_sec=a.ts_tolerance_sec,
               max_rows_per_file=a.max_rows_per_file)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
