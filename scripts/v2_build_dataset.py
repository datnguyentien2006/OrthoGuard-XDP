#!/usr/bin/env python3
"""Build the signed v2 dataset manifest from labeled Parquet shards.

Scans shard directories, hard-verifies the ABI lock and column set,
assigns leakage-free splits, generates LODO folds and runs the
shortcut/bias audit. Writes manifest.json (self-signed SHA-256, plus
HMAC when ORTHOGUARD_MANIFEST_KEY is set) and prints a dashboard.
"""
import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import dataset_hygiene as H  # noqa: E402
from control_plane.v2 import parquet_io, schema_v2  # noqa: E402


def discover(paths):
    out = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out += sorted(str(x) for x in p.rglob("*.parquet"))
        elif p.suffix == ".parquet":
            out.append(str(p))
        else:
            raise SystemExit("not a parquet shard or directory: %s" % p)
    if not out:
        raise SystemExit("no parquet shards found under %s" % paths)
    return out


def dashboard(m):
    print("=" * 78)
    print("OrthoGuard-XDP v2 dataset manifest  abi=%s..." % m["abi_sha256"][:16])
    print("datasets=%d shards=%d flows=%d snapshots=%d"
          % (m["num_datasets"], m["num_shards"], m["num_flows"],
             m["num_snapshots"]))
    cov = m["short_flow_coverage"]["overall"]
    print("short snapshots=%d (%.1f%%)  long snapshots=%d"
          % (cov["short_snapshots"], cov["short_pct"],
             cov["long_snapshots"]))
    for did, d in m["datasets"].items():
        hp = d["host_pair_overlap_train_test"]
        warn = " SOURCE_BALANCE_WARN" if d["source_balance_warning"] else ""
        print("  %-18s flows=%-7d snaps=%-7d fam=%s hp_overlap=%.4f%s"
              % (did, d["flows"], d["snapshots"], d["y_family"],
                 hp["overlap_rate"], warn))
    lodo = m["lodo_folds"]
    print("lodo folds=%d%s" % (len(lodo),
                              " (needs >=2 datasets)" if not lodo else ""))
    sa = m["shortcut_audit"]
    print("shortcut audit rows=%d positives=%d warnings=%d"
          % (sa["rows"], sa["positives"], len(sa["shortcut_warnings"])))
    for w in sa["shortcut_warnings"]:
        print("  SHORTCUT_WARNING %s auc=%.6f" % (w["feature"], w["auc"]))
    print("=" * 78)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("shards", nargs="+", help="shard dirs or .parquet files")
    ap.add_argument("--manifest", default="manifest.json")
    ap.add_argument("--auc-cap", type=int, default=100000)
    ap.add_argument("--golden-mod", type=int, default=20)
    ap.add_argument("--train-frac", type=float, default=0.7)
    ap.add_argument("--cal-frac", type=float, default=0.1)
    ap.add_argument("--auc-hi", type=float, default=0.985)
    ap.add_argument("--auc-lo", type=float, default=0.015)
    ap.add_argument("--verify-abi-lock", action="store_true")
    ap.add_argument("--dashboard-json", default=None)
    a = ap.parse_args(argv)
    if a.verify_abi_lock:
        from control_plane.v2 import abi_v2

        if abi_v2.check() != 0:
            raise SystemExit("ABI v2 lock check failed")
    shards = discover(a.shards)
    m = H.build_manifest(shards, auc_cap=a.auc_cap, golden_mod=a.golden_mod,
                         train_frac=a.train_frac, cal_frac=a.cal_frac,
                         auc_hi=a.auc_hi, auc_lo=a.auc_lo)
    assert H.verify_manifest(m), "manifest self-signature failed"
    parquet_io.write_json(a.manifest, m)
    dashboard(m)
    if a.dashboard_json:
        parquet_io.write_json(a.dashboard_json, {
            "num_datasets": m["num_datasets"],
            "num_flows": m["num_flows"],
            "num_snapshots": m["num_snapshots"],
            "short_pct": m["short_flow_coverage"]["overall"]["short_pct"],
            "shortcut_warnings": m["shortcut_audit"]["shortcut_warnings"],
            "lodo_folds": len(m["lodo_folds"]),
            "manifest_sha256": m["signature"]["sha256"],
            "abi_sha256": m["abi_sha256"],
        })
    return 0


if __name__ == "__main__":
    sys.exit(main())
