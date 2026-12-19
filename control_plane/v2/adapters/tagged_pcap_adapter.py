#!/usr/bin/env python3
"""Directly-labeled PCAP adapter (pure cohorts).

For captures whose whole file has one known label: DoHBrw-2020,
MAWI WIDE backbone (benign), DNS tunneling captures, and local live
captures. Streams straight from og-extract-v2 - including .pcap.gz /
.pcap.zst through `gzip -dc` / `zstd -dc` pipes - into Parquet shards
with bounded Python memory (the shard writer chunks at 100k rows).
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402


def family_id(name):
    if isinstance(name, int) or str(name).isdigit():
        return int(name)
    key = str(name).strip().upper()
    for fid, fname in schema_v2.FAMILY_NAMES.items():
        if key == fname:
            return fid
    raise SystemExit("unknown family %r (use 0..3 or %s)"
                     % (name, list(schema_v2.FAMILY_NAMES.values())))


def build(pcap, dataset_id, out_dir, y_bin, y_family, y_subtype,
          extractor=None, max_snaps=8, max_rows_per_file=0):
    fam = family_id(y_family)
    if int(y_bin) == 0 and fam != schema_v2.BENIGN:
        raise SystemExit("y_bin=0 requires BENIGN family")
    if int(y_bin) == 1 and fam == schema_v2.BENIGN:
        raise SystemExit("y_bin=1 requires an attack family")
    label = (int(y_bin), fam, str(y_subtype))
    extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
    return common.build_shard(
        pcap, dataset_id, out_dir, lambda r: label, extractor=extractor,
        extra_args=extra, max_rows_per_file=max_rows_per_file)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    common.add_common_args(ap)
    ap.add_argument("--y-bin", type=int, required=True, choices=[0, 1])
    ap.add_argument("--y-family", required=True,
                    help="0..3 or a FAMILY_NAMES value")
    ap.add_argument("--y-subtype", required=True)
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    st = build(a.pcap, a.dataset_id, a.out_dir, a.y_bin, a.y_family,
               a.y_subtype, extractor=a.extractor,
               max_snaps=a.max_snaps_per_flow,
               max_rows_per_file=a.max_rows_per_file)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
