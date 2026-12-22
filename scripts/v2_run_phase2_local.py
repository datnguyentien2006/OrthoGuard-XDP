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
from control_plane.v2.distill import students as S  # noqa: E402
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
    ap.add_argument("--modern-share", type=float, default=None,
                    help="target effective gradient share of the "
                         "og_modern_cia train_pool cohort (benign AND "
                         "attacks; clamped to the 8-12%% band; default "
                         "students.MODERN_COHORT_SHARE)")
    ap.add_argument("--allow-no-parity", action="store_true",
                    help="do not fail the run when C parity did not run "
                         "(og_eval_v2 not built)")
    a = ap.parse_args(argv)
    if a.modern_share is not None:
        S.configure_modern_cohort(a.modern_share)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = sorted(str(p) for p in Path(a.shards_dir).rglob("*.parquet"))
    if not paths:
        raise SystemExit("no parquet shards under %s" % a.shards_dir)
    caps = None if a.no_caps else DEFAULT_CAPS
    row_cap = a.smoke_rows if a.smoke_rows else a.row_cap
    print("shards=%d caps=%s modern_cohort_share=%.3f rss_mb=%.1f"
          % (len(paths), caps, S.MODERN_COHORT_SHARE, rss_mb()), flush=True)
    t0 = time.time()
    m = EV.run(paths, str(out / "v2-phase2-distillation-eval.json"),
               row_cap=row_cap, parity_rows=a.parity_rows,
               max_lodo_folds=a.max_lodo_folds, dataset_caps=caps,
               export_dir=str(out / "models"))
    par = m["pillar6_eot_and_parity"].get("parity", {})
    parity_models = par.get("models", {})
    if not parity_models:
        print("DONE wall_s=%.1f rows=%d rss_mb=%.1f"
              % (time.time() - t0, m["rows_total"], rss_mb()), flush=True)
        print("PARITY: SKIPPED (og_eval_v2 not built or parity block "
              "absent); pass --allow-no-parity to accept", flush=True)
        return 0 if a.allow_no_parity else 2
    mm = sum(v["mismatches"] for v in parity_models.values())
    print("DONE wall_s=%.1f rows=%d rss_mb=%.1f parity_mismatches=%d "
          "parity_rows=%d models=%d"
          % (time.time() - t0, m["rows_total"], rss_mb(), mm,
             par.get("rows_per_model", 0), len(parity_models)),
          flush=True)
    return 0 if mm == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
