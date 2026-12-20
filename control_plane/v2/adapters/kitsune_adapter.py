#!/usr/bin/env python3
"""Kitsune adapter: .pcap/.pcapng + per-packet label CSV.

Kitsune ships one folder per attack: <Attack>/<Attack>_pcap.pcapng,
<Attack>_labels.csv (per-packet labels) and a huge derived feature CSV
(ignored - features always come from og-extract-v2).

Labeling is causal: when the label CSV yields an attack onset
timestamp, a flow snapshot is ATTACK only if snap_ts_us >= onset
(so the benign prefix of the capture stays benign); otherwise the
folder name labels the whole capture. The label CSV column names are
auto-detected (ts/timestamp/time + label/attack/is_attack/y) and can
be overridden.
"""
import argparse
import csv
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import parquet_io, schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402

KITSUNE_FOLDERS = {
    "arp mitm": (1, 3, "kitsune_arp_mitm"),
    "active wiretap": (1, 3, "kitsune_active_wiretap"),
    "fuzzing": (1, 3, "kitsune_fuzzing"),
    "mirai botnet": (1, 2, "kitsune_mirai"),
    "os scan": (1, 3, "kitsune_os_scan"),
    "ssdp flood": (1, 1, "kitsune_ssdp_flood"),
    "ssl renegotiation": (1, 1, "kitsune_ssl_renegotiation"),
    "syn dos": (1, 1, "kitsune_syn_dos"),
    "video injection": (1, 3, "kitsune_video_injection"),
}

TS_KEYS = ("ts", "timestamp", "time", "flow start", "start", "start time")
LABEL_KEYS = ("label", "attack", "is attack", "is_attack", "y", "class")
TRUTHY = ("1", "true", "attack", "malicious", "anomaly", "yes")


def map_kitsune(folder_name):
    """(y_bin, y_family, y_subtype) from the Kitsune attack folder."""
    key = " ".join(str(folder_name).lower().replace("_", " ").split())
    if key not in KITSUNE_FOLDERS:
        raise KeyError("unknown Kitsune attack folder %r" % folder_name)
    return KITSUNE_FOLDERS[key]


def parse_packet_labels(csv_path, ts_col=None, label_col=None):
    """(onset_us or None, stats) from a per-packet label CSV."""
    stats = {"rows": 0, "attack_rows": 0, "ts_column": None,
             "label_column": None}
    onset = None
    with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
        rd = csv.DictReader(f)
        hdr = {common.norm_header(h): h for h in (rd.fieldnames or [])}
        tk = ts_col or next((hdr[k] for k in TS_KEYS if k in hdr), None)
        lk = label_col or next((hdr[k] for k in LABEL_KEYS if k in hdr), None)
        stats["ts_column"], stats["label_column"] = tk, lk
        if tk is None or lk is None:
            return None, stats
        for row in rd:
            stats["rows"] += 1
            val = str(row.get(lk, "")).strip().lower()
            is_atk = val in TRUTHY or (val and val not in
                                       ("0", "benign", "normal", "false", "-"))
            if not is_atk:
                continue
            stats["attack_rows"] += 1
            ts = common.parse_ts_seconds(row.get(tk))
            if ts is not None and (onset is None or ts < onset):
                onset = ts
    return (None if onset is None else int(onset * 1e6)), stats


def make_label_fn(folder_name, onset_us=None):
    atk = map_kitsune(folder_name)
    ben = (0, schema_v2.BENIGN, "kitsune_benign_prefix")
    if onset_us is None:
        return lambda r: atk

    def fn(r):
        return atk if r["snap_ts_us"] >= onset_us else ben
    fn.onset_us = onset_us
    return fn


def build(pcap, dataset_id, out_dir, labels_csv=None, onset_ts_us=None,
          extractor=None, max_snaps=8, max_rows_per_file=0,
          ts_col=None, label_col=None):
    folder = Path(pcap).parent.name or Path(pcap).stem
    lab_stats = None
    if onset_ts_us is None and labels_csv:
        onset_ts_us, lab_stats = parse_packet_labels(labels_csv, ts_col,
                                                     label_col)
    fn = make_label_fn(folder, onset_ts_us)
    extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
    st = common.build_shard(
        pcap, dataset_id, out_dir, fn, extractor=extractor,
        extra_args=extra, max_rows_per_file=max_rows_per_file)
    st["kitsune_folder"] = folder
    st["attack_onset_us"] = onset_ts_us
    if lab_stats is not None:
        st["packet_labels"] = lab_stats
    return st


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    common.add_common_args(ap)
    ap.add_argument("--labels-csv", default=None)
    ap.add_argument("--onset-ts-us", type=int, default=None)
    ap.add_argument("--ts-col", default=None)
    ap.add_argument("--label-col", default=None)
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    st = build(a.pcap, a.dataset_id, a.out_dir, labels_csv=a.labels_csv,
               onset_ts_us=a.onset_ts_us, extractor=a.extractor,
               max_snaps=a.max_snaps_per_flow,
               max_rows_per_file=a.max_rows_per_file, ts_col=a.ts_col,
               label_col=a.label_col)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        parquet_io.write_json(a.json_out, st)
    return 0


if __name__ == "__main__":
    sys.exit(main())
