#!/usr/bin/env python3
"""Local-first Phase 2 distillation & head-to-head bake-off.

Uses the EXACT control_plane/v2/distill pipeline (TypedCorpus, Teacher,
all 10 integer students/baselines, 6 pillars, C-parity, model export) -
no forked logic. RAM-safe streaming caps keep WSL2 under its budget.

Usage: python3 scripts/v2_run_phase2_local.py \
    --shards-dir datasets/v2_shards/ingest_v3 \
    --out-dir /tmp/og_v2_phase2_final
"""
import argparse
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2.distill import evaluator as EV  # noqa: E402
from control_plane.v2.distill.data_loader import rss_mb  # noqa: E402

# Streaming per-(dataset, family) flow caps. Minority cohorts are uncapped.
DEFAULT_CAPS = {
    "iot23_stratosphere": 600000,   # per family cell
    "kaggle_dns_tunneling": 150000,  # pure-DNS shortcut guard (< mawi)
    "kaggle_dos_pcaps": 500000,
    "kaggle_kitsune": 500000,
    "kaggle_tii_ssrc_23": 500000,
    "kaggle_attack_scenarios": 500000,
}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--shards-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--row-cap", type=int, default=3200000)
    ap.add_argument("--smoke-rows", type=int, default=0,
                    help="fast gate: subsample to N rows (0 = full corpus)")
    ap.add_argument("--parity-rows", type=int, default=20000)
    ap.add_argument("--max-lodo-folds", type=int, default=0,
                    help="0 = ALL public LODO folds (default)")
    ap.add_argument("--no-caps", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = sorted(str(p) for p in Path(a.shards_dir).rglob("*.parquet"))
    if not paths:
        raise SystemExit("no parquet shards under %s" % a.shards_dir)
    caps = None if a.no_caps else DEFAULT_CAPS
    row_cap = a.smoke_rows if a.smoke_rows else a.row_cap
    print("shards=%d caps=%s rss_mb=%.1f" % (len(paths), caps, rss_mb()),
          flush=True)
    t0 = time.time()
    m = EV.run(paths, str(out / "v2-phase2-distillation-eval.json"),
               row_cap=row_cap, parity_rows=a.parity_rows,
               max_lodo_folds=a.max_lodo_folds, dataset_caps=caps,
               export_dir=str(out / "models"))
    par = m["pillar6_eot_and_parity"].get("parity", {})
    mm = sum(v["mismatches"] for v in par.get("models", {}).values())
    print("DONE wall_s=%.1f rows=%d rss_mb=%.1f parity_mismatches=%d "
          "parity_rows=%d models=%d"
          % (time.time() - t0, m["rows_total"], rss_mb(), mm,
             par.get("rows_per_model", 0), len(par.get("models", {}))),
          flush=True)
    return 0 if mm == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
