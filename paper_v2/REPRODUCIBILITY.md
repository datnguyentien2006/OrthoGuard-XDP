# OrthoGuard-XDP v2 - Artifact Evaluation and Reproducibility Guide

This guide maps every table and figure in `paper_v2/main.tex` to the
on-disk receipts under `docs/receipts/v2/` that back it, records the SHA-256
provenance of those receipts, and lists the exact verification commands.
All numbers cited here are read from those receipts; no new measurement,
LaTeX build, pytest run, NetNS/XDP run or git operation was used to compile
this guide. The Phase 6 manuscript keeps eight tables in the main body and
moves the detailed evidence tables to Appendices A-D; section 3.2 maps that
main-body versus appendix layout to receipts.

## 1. Environment and measured scope

The environment recorded in the receipts is:

- Linux `6.18.58.1-microsoft-standard-WSL2` (`x86_64`), host
  `Linux 6.18.58.1-microsoft-standard-WSL2` - Phase 4C rescore
  `environment.host` (`docs/receipts/v2/phase4c/phase2-errata-rescore.json`),
  Phase 5A latency `environment.release` / `.machine` / `.uname`
  (`docs/receipts/v2/phase5/latency-10trial-stats.json`), Phase 5A T4
  `environment.*` (`docs/receipts/v2/phase5/t4-5trial-stats.json`), and the
  `uname` / `clang` / `gcc` header of
  `docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt`.
- Python `3.12.3` - Phase 4C rescore `environment.python`, Phase 5A latency and
  T4 `environment.python`, Phase 5A non-regression receipt
  (`platform linux -- Python 3.12.3, pytest-9.2.0`).
- numpy `2.5.5` - Phase 4C rescore `environment.numpy`.
- pytest `9.2.0` - `docs/receipts/v2/phase5/nonregression-receipt.txt`
  (`pytest-9.2.0`).
- clang `18.1.3` (`Ubuntu clang version 18.1.3 (1ubuntu1)`) and gcc `13.3.0`
  (`gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`) - header of
  `docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt`.

No version of scipy or matplotlib is recorded in the cited receipts, so no
version is asserted here; the figure rebuild command uses whatever the local
environment provides.

Measured/tested scope:

- Live testbed: Linux NetNS veth with generic (SKB) XDP ingress plus clsact
  TC egress under WSL2 (`docs/receipts/v2/phase4c/live-redteam-metrics.json`
  `environment.honesty`; `t4-5trial-stats.json` `environment.honesty`). The
  live R1-R7 and T4 runs report functional stage/egress counters, not
  detection-quality, latency or throughput.
- Latency: `BPF_PROG_TEST_RUN` kernel durations on the generic XDP/TC path
  under WSL2, reported in ns/pkt (`latency-10trial-stats.json`
  `method.units`, `method.honesty`, `environment.honesty`). These are generic-
  path ns/pkt numbers, NOT native-NIC or hardware Mpps measurements (Rule 9).
- Offline evidence: a frozen-model rescore on the capped local corpus of
  `1,021,190` rows drawn from eight public datasets plus modern C-I-A
  hard-negatives (six capped public sources: `iot23_stratosphere`,
  `kaggle_attack_scenarios`, `kaggle_dns_tunneling`, `kaggle_dos_pcaps`,
  `kaggle_kitsune`, `kaggle_tii_ssrc_23`; plus CTU-13 and MAWI benign; plus
  the modern C-I-A hard-negative dataset `og_modern_cia`). Split totals are
  train `706,659` / calibration `102,310` / test `205,608`;
  `phase2-errata-rescore.json` `run.rows_loaded`, `splits.*`. Held-out
  reconciliation: the three splits total `1,014,577`, and the remaining
  `6,613` loaded rows belonging to immutable `golden_benign` flows are held
  out by `dataset_hygiene.assign_splits` before the train/cal/test split and
  absent from all three splits (`control_plane/v2/dataset_hygiene.py`). It is
  not a full raw-corpus run and not live traffic.
- T4 5+5: five bidirectional and five RX-only trials (ten total, fresh testbed
  and teardown per trial). The result is mixed: 4/5 bidirectional and 5/5
  RX-only trials completed `268,990` bytes, while bidirectional trial 5
  stopped at ping after `16` rows / `16,534` bytes with `14` blocked packets;
  the paired difference is `0` in four pairs and `252,456` in pair 3 (median
  `0`, mean `50,491.2`, max `252,456`). No defense benefit or mode-superiority
  conclusion is drawn (`t4-5trial-stats.json`
  `stats.measured_difference.bytes_rx_minus_bidir`, `trials[0..9].summary`).

## 2. Commit, provenance and ABI SHA-256

- Branch/commit: `v2-next` at `a5c2dc3` (the Phase 5B commit that added the
  publication-ready LaTeX manuscript, bibliography, this guide, the static
  TeX auditor and its tests). The Phase 5A receipts (R10-R16) were generated
  at `ad7eeb4`; the Phase 4C, 4A-2 and 4B-3 receipts (R1-R9) are earlier
  committed artefacts. The Phase 6 revision of `paper_v2/main.tex` and the
  matching updates to this guide, `scripts/v2_phase5b_audit_tex.py` and
  `tests/v2/test_phase5b_paper.py` are working-tree changes on top of
  `a5c2dc3`, not part of that commit. The Phase 6 manuscript audit/build
  receipts for this revision are written by the primary-agent verification
  step under `docs/receipts/v2/phase6/` (see section 3.3); the data receipts
  R1-R16 are unchanged and remain the source for every measured number.
- Canonical v2 ABI SHA-256 (30 features):
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`.
  Recorded in `docs/receipts/v2/phase4c/phase2-errata-rescore.json`
  `frozen_model_load.specs_reattach.abi_sha256` and re-checked in
  `docs/receipts/v2/phase5/nonregression-receipt.txt`
  (`canonical_sha256`, `ABI_HASH_CHECK: PASS`, `ABI_V2_CHECK: PASS`,
  `FEATURE_NAMES = 30 OK`).
- Re-verify the ABI hash from the repo root:

  ```
  python3 scripts/v2_gen_abi_hash.py --check
  python3 control_plane/v2/abi_v2.py --check
  ```

- Receipt SHA-256 provenance: each row below is the full SHA-256 of the file
  bytes on disk at the time of writing. Re-verify any row from the repo root
  with `sha256sum <path>`.

| id | path | sha256 |
|---|---|---|
| R1 | `docs/receipts/v2/phase4c/phase2-errata-rescore.json` | `823504752af5d7d9020e6d1d8afb89016c68803ef94eb9b9fbfb1ef8fa8649c1` |
| R2 | `docs/receipts/v2/phase4c/live-redteam-metrics.json` | `1178feb7f6b196b9397be1a107df15570ed751589540e7d56d2e62b3d1f33e8a` |
| R3 | `docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt` | `85a99fdcdbbe81499cc36e6a9ab5ba7360d9e3c9f0bedafb3bbc0f1fee9aa433` |
| R4 | `docs/receipts/v2/phase4c/c-parity-receipt.txt` | `a97daa15d85e2a46513d2eac1bc1cb794ca55eb1d94f7276f43326cdbea91c2a` |
| R5 | `docs/receipts/v2/phase4c/nonregression-receipt.txt` | `761277eed7871af81af4d4661ad02bdc6f5e4bd32621f09b22e47631c99c8967` |
| R6 | `docs/receipts/v2/phase4c/cleanup-receipt.txt` | `1ea17f98d2c849c45a8b1ca02eadf437d943b421bcb974182f16ffaf37d23fa5` |
| R7 | `docs/receipts/v2/phase4a2/phase2-full-run-eval.json` | `36ce3764d2d5cd57c18484a666cb35360e37847bfebc45115dc9da9bbfdfc752` |
| R8 | `docs/receipts/v2/phase4b3/live-redteam-metrics.json` | `cb7ffbec552ecad19a0ba2b4afbc302e1bce40f70f9c00480173c4d8b7358fd8` |
| R9 | `docs/receipts/v2/phase4b3/phase2-errata-rescore.json` | `b3e2a0bd1b603e85a9915944799c97b403c122f73e128f57849e0edbad714b8f` |
| R10 | `docs/receipts/v2/phase5/latency-10trial-stats.json` | `c0216da8c460550a3754e33a66bfec258aaf7080b9a851da9efe2f9ce257a191` |
| R11 | `docs/receipts/v2/phase5/latency-10trial-receipt.txt` | `4b00d2cd1f21afe2bc9f141287c5f3891725f9adabadc08a55b74ebc87fbcb4b` |
| R12 | `docs/receipts/v2/phase5/t4-5trial-stats.json` | `c3a6cd58e65529791bb8422f2b7a8852b0e6fe4fd6ef95d8ccd766c4d46dfc08` |
| R13 | `docs/receipts/v2/phase5/t4-5trial-receipt.txt` | `609837e32d25021d41be6fdf57e5273da71bfd3c459890434bc7ac9604faab45` |
| R14 | `docs/receipts/v2/phase5/figures-build-receipt.txt` | `1f29891dadf86ef4dd13033b9a0be061dd37b6c6385576dd3e23097089205f24` |
| R15 | `docs/receipts/v2/phase5/nonregression-receipt.txt` | `e0a8224ea7270ebc301db56d7a7b4e982183dad61874dcc680b49e766bec154b` |
| R16 | `docs/receipts/v2/phase5/cleanup-receipt.txt` | `e9b24e4bafdcf9c2bf76205cf32aeb4aa37f4a5f3b3fe17ab3253ee6f9f54a8a` |
| - | `docs/receipts/v2/phase5/paper-numbers-manifest.md` | `50164c6a00f27aa95870e56e1c966f1ec057be99ea03187fef2e99a7fbe90e4e` |

The master evidence-to-paper map (sections, keys, honesty lists, figure
captions) is `docs/receipts/v2/phase5/paper-numbers-manifest.md`.

The Phase 6 manuscript audit/build receipts for this revision are recorded
under `docs/receipts/v2/phase6/`: `tex-audit-receipt.txt` (auditor stdout
with `--log`), `latex-build-receipt.txt` (Tectonic build and log scan),
`nonregression-receipt.txt` and `phase6-summary.md`. Page counts and
typography/log-hygiene numbers are reported there and are not repeated or
hardcoded in this guide.

## 3. Figure and table to receipt map

### 3.1 Figures

All six figure PDFs included by `paper_v2/main.tex` live under
`docs/receipts/v2/phase5/figures/` and are referenced directly by relative
path `../docs/receipts/v2/phase5/figures/<stem>.pdf` (no duplicate copies in
`paper_v2/`). The build receipt is R14
(`docs/receipts/v2/phase5/figures-build-receipt.txt`, command
`python3 scripts/v2_phase5_make_figures.py`, `rc=0`, 12 files = 6 PDF +
6 PNG, `date_utc 2026-12-26T00:27:41Z`).

| Fig. | Label | Artifact | Source receipt(s) and JSON keys |
|---|---|---|---|
| 1 | `fig:fig1` | `fig1_cascade_fpr_curves.pdf` | R1 `table4_flow_cascade_and_operating_curve.operating_curve_strict_tier2.<target>.models.<model>.*`; R1 `...headline_cascade.per_cia_family_recall.*` |
| 2 | `fig:fig2` | `fig2_eot_adversarial_robustness.pdf` | R1 `table7_eot_salt_aware.B2.models.*`, `.B4.models.*` |
| 3 | `fig:fig3` | `fig3_kernel_latency_and_verifier.pdf` | R10 `stats.<path>.<stat>`; R11 `STATS <path>`; R3 `program[0..5]: verified insns=` and `processed N insns` lines |
| 4 | `fig:fig4` | `fig4_lodo_and_modern_scorecard.pdf` | R7 `pillar2_public_lodo.*`; R1 `table6_modern_scorecard.*`; R4 `TOTAL comparisons=200000 mismatches=0`, `C_PARITY: PASS` |
| 5 | `fig:fig5` | `fig5_live_redteam_summary.pdf` | R2 `r1.*`-`r6.*`, `r3.dns_tunnel_vs_cdn.*`, `shipped_thresholds` |
| 6 | `fig:fig6` | `fig6_rule3_t4_5trial_ablation.pdf` | R12 `trials[0..9].summary.*`, `stats.bidir.*`, `stats.rx_only.*`, `stats.measured_difference.*` |

Figure file sizes recorded in R14 (and present on disk):

| stem | PDF bytes | PNG bytes |
|---|---|---|
| `fig1_cascade_fpr_curves` | 28,999 | 246,021 |
| `fig2_eot_adversarial_robustness` | 29,548 | 332,691 |
| `fig3_kernel_latency_and_verifier` | 33,281 | 305,744 |
| `fig4_lodo_and_modern_scorecard` | 35,003 | 638,597 |
| `fig5_live_redteam_summary` | 32,145 | 452,825 |
| `fig6_rule3_t4_5trial_ablation` | 30,804 | 432,596 |

### 3.2 Tables (Phase 6 main-body versus appendix layout)

Phase 6 places eight tables in the main body (`tab:arch`,
`tab:bakeoff_cascade`, `tab:eot`, `tab:verifier`, `tab:latency`,
`tab:live`, `tab:t4summary`, `tab:related`) and keeps the remaining evidence
tables in Appendices A-D: A `tab:receipts`; B `tab:maps`, `tab:features`;
C `tab:corpus`, `tab:curve`, `tab:lodo`, `tab:scorecard`, `tab:criteria`,
`tab:tier1cohorts`; D `tab:live_counters`, `tab:t4trials`. The split is
presentation only: the receipt sources and keys are unchanged from the
Phase 4C/5A evidence set.

#### Main-body tables (8)

| Table | Label | Content | Source receipt(s) and keys / lines |
|---|---|---|---|
| Related-Work Comparison Matrix | `tab:related` | Five design axes with qualitative `Yes` / `---` / `N/A` cells and representative citations only | No measurement receipt: qualitative comparison whose claims are citations in `paper_v2/references.bib` (no prior-work metric asserted). |
| Architecture and feature summary | `tab:arch` | Six program slots, six shared maps, Tier-1 leaf classes, 30-feature families, shipped thresholds | Declarations `data_plane/v2/og_maps_v2.h`, `common/og_abi_v2.h`, `common/og_features_v2.h`; leaf classes R2 `tier1_leaf_class_provenance.*`; shipped thresholds R1 `table4_flow_cascade_and_operating_curve.headline_cascade.thresholds` and `.tau_2_calibration.tau_2_mlp`; full dictionaries in appendix `tab:maps` / `tab:features` (not a new measurement). |
| Clean bake-off and headline cascade | `tab:bakeoff_cascade` | Panel A clean bake-off (macro ROC-AUC; balanced diagnostic ROC-AUC); Panel B headline strict Tier-2 cascade over 200,051 flows | R7 `pillar1_within_dataset_temporal_holdout.macro_roc_auc_two_class_datasets.*` and `.balanced_diagnostic_cal_golden_benign_vs_test_attack.*`; R1 `table4_flow_cascade_and_operating_curve.headline_cascade.*` (`flows`, `recall`, `f1`, `fpr`, `pr_auc`, `short_flow_recall`, `short_flow_fpr`, `clean_non_mawi_fpr`, `thresholds`, `tier_stats`, `per_cia_family_recall`). |
| EoT salt-aware budgets B2/B4 | `tab:eot` | Per-model clean/adaptive detection, FPR, ROC-AUC and threshold; `n=1,200` min-of-5 rescore draw (the `n=3,000` draw is text-only) | R1 `table7_eot_salt_aware.B2.models.*`, `.B4.models.*` (`.salt_known`, `.salt_unaware`, fields `det_rate_adv_at_thr`, `det_rate_clean_at_thr`, `fpr_adv_at_thr`, `fpr_clean_at_thr`, `roc_auc_adv`, `roc_auc_clean`, `threshold_cal_1p5`); sample/calibration in `table7_eot_salt_aware.sample`, `.statistic`, `.threshold_calibration`. |
| Verifier and harness | `tab:verifier` | Six programs, processed instructions at load (limit 1,000,000), max states/insn, total states; build rc and harness | R3 `program[0..5]: verified insns=`, `processed N insns (limit 1000000)`, `== summary: 5264 checks, 0 failures ==`, `rc1=0`-`rc4=0`, `HARNESS: PASS`, `harness_rc=0`. |
| Ten-trial latency | `tab:latency` | 7 paths x min/p25/median/mean/p75/p95/IQR/max (ns/pkt, 10 trials) | R10 `stats.<path>.<stat>`; R11 `STATS <path>` lines; method in R10 `method.*`. |
| Live R1-R7 summary | `tab:live` | Compact R1-R7 stage/egress counters, shipped thresholds and clean teardown | R2 `r1.*`-`r7.*`, `shipped_thresholds`, `environment`; full per-counter table in Appendix D `tab:live_counters` (Phase 4B-3 Before values are R8 and are not in this table). |
| T4 five-plus-five summary | `tab:t4summary` | Rule-3 5+5 summary: completed uploads, bytes, blocked, stage/egress deltas, paired differences | R12 `trials[0..9].summary.*`, `stats.bidir.*`, `stats.rx_only.*`, `stats.measured_difference.*`, `checks.*`; per-trial rows in Appendix D `tab:t4trials`. |

#### Appendix tables (A-D)

| Appendix | Table | Label | Content | Source receipt(s) and keys / lines |
|---|---|---|---|---|
| A | Receipt-to-claim evidence map | `tab:receipts` | List of primary receipt paths and their roles | R1-R16 paths listed in section 2 and the manifest `docs/receipts/v2/phase5/paper-numbers-manifest.md` (no numeric measurement). |
| B | Shared v2 BPF maps | `tab:maps` | 6 maps, types, max entries; flow/model map key/value sizes | R3 load-log lines `libbpf: map '<name>': found type = N` and map/key/value size lines; declarations in `data_plane/v2/og_maps_v2.h` (not a measurement). |
| B | Canonical 30-feature contract | `tab:features` | Feature names/indices `f0`-`f29` | Contract source `common/og_abi_v2.h`, `common/og_features_v2.h`; ABI hash `frozen_model_load.specs_reattach.abi_sha256` in R1 and R15 (`FEATURE_NAMES = 30 OK`, `ABI_HASH_CHECK: PASS`). No measurement receipt. |
| C | Corpus and splits | `tab:corpus` | Rows, caps, splits, modern routing, upweight, diagnostic cohort | R1 `run.rows_loaded`, `inputs.*`, `splits.*`; R7 `rows_total`, `train_rows`, `cal_rows`, `test_rows`, `modern_hard_negative_upweight.*`, `phase2c_modern_split_routing.*`, `pillar1_within_dataset_temporal_holdout.balanced_diagnostic_cal_golden_benign_vs_test_attack.*`. |
| C | Strict Tier-2 operating curve | `tab:curve` | 4 targets x 3 models | R1 `table4_flow_cascade_and_operating_curve.operating_curve_strict_tier2.target_0.5pct|target_1.0pct|target_1.5pct|target_2.0pct.models.<model>.*`. |
| C | Six-fold public LODO | `tab:lodo` | Per-fold and macro LODO metrics | R7 `pillar2_public_lodo.n_folds`, `n_folds_nonnull`, `macro_pr_auc_teacher`, `macro_recall_at_operating_point_teacher`, `macro_roc_auc_teacher`, `macro_roc_auc_tier0_5`, `folds.fold_0..fold_5.*`, `quarantine`, `mawi_time_disjoint_split.*`. |
| C | Modern scorecard | `tab:scorecard` | 22 populated scenario cells | R1 `table6_modern_scorecard.populated_scenarios`, `compound.*`, `dns_tunnel_vs_cdn.*`, `bulk_exfil_vs_chunked_upload.*`, `compound_and_modern_dos.*`, `extra_regimes.*`, `portscan_regimes.*`, `keepalive_survival`, `tau_05`, `tau_2`. |
| C | Six-criterion acceptance block | `tab:criteria` | Criteria 1-6 verdicts and recorded components; 5/6 PASS | R7 `quality_gates.gates_passed`, `gates_total`, `gates.gate1_tier1.*`, `gate2_cascade_recall.*`, `gate3_tinymlp.*`, `gate4_public_lodo.*`, `gate5_modern_scorecard.*`, `gate6_eot.*`. |
| C | Tier-1 views and cohorts | `tab:tier1cohorts` | Exported views, all-stage test, eligible stage-3/4, by-stage, test-row codes, clear-attack TPR | R1 `table6_modern_scorecard.tier1_holdout_metrics.*` and `frozen_model_load.recalibrated_not_retrained.tier1_views.*`; exported-view fields in R7. |
| D | Live R1-R7 counters | `tab:live_counters` | Full R1-R7 stage/egress counters, tail-call failures, teardown | R2 `r1.*`-`r7.*`, `shipped_thresholds`, `environment` (Phase 4B-3 Before values are R8 and are not in this table). |
| D | T4 five-plus-five per-trial rows | `tab:t4trials` | 10 trials: mode, outcome, rows, bytes, block, periodic, egress, elapsed, pings | R12 `trials[0..9].summary.*`; per-mode and paired stats in `stats.bidir.*`, `stats.rx_only.*`, `stats.measured_difference.*`; checks in `checks.*`. |

### 3.3 Calibration, thresholds and hygiene receipts

| Item | Receipt(s) and keys |
|---|---|
| Recalibration details and thresholds | `docs/receipts/v2/phase4b3/recalibration.json` (`thresholds.tau_05`, `.tau_2_gbdt`, `.tau_2_mlp`, `cohorts.*`, `guard_q`, `target_fpr`, `tier0_5.*`, `tier2_gbdt.*`, `tier2_mlp.*`, `tier1_views_rebuilt.*`); shipped values also read back in R1 `table6_modern_scorecard.tau_05`/`.tau_2`, R1 `table4_flow_cascade_and_operating_curve.headline_cascade.thresholds`, R2 `shipped_thresholds`, R12 `shipped_thresholds`, and R1 `...headline_cascade.tau_2_calibration.*`. The Phase 4B-3 recalibration was not re-measured by Phase 4C. |
| Tier-1 leaf-class demotion rule | R1 `frozen_model_load.recalibrated_not_retrained.tier1_views.*` (`n_clear_attack_leaves_before` 4, `_after` 3, `_demoted` 1, collision rows 16 clean-public / 0 modern, `clear_attack_benign_fpr` 0.0); R2 `tier1_leaf_class_provenance.*` (vector length 64, CLEAR_ATTACK [23,29,39], CLEAR_BENIGN [17]); rule text in `docs/receipts/v2/phase4b3/phase4b3-summary.md`. |
| C versus Python parity | R4 (`parity_csv rows=20000 models=10`, per-model `rows=20000 mismatches=0`, `TOTAL comparisons=200000 mismatches=0`, `C_PARITY: PASS`); R1 `frozen_model_load.c_parity.*`. |
| Figure build | R14 (`FIG1`-`FIG6` source lists and sizes, `rc=0`, `== count == 12`); result written under `docs/receipts/v2/phase5/figures/`. |
| Non-regression / ABI / cross-layer audit | R5 (Phase 4C suites, ABI hash, `OVERALL: PASS (10/10 checks passed)`, post-QA re-verification) and R15 (Phase 5A: pytest 15 passed in 1.42 s, plain runner 15 passed / 0 skipped / 0 failed, `ABI_HASH_CHECK: PASS`, `ABI_V2_CHECK: PASS`, `FEATURE_NAMES = 30 OK`, cross-layer audit 10/10, frozen surface untouched). |
| Cleanup | R6 (Phase 4C no `og_v2` netns/bpffs/leftover dirs) and R16 (Phase 5A cleanup after stats bench: no netns `og_v2` entries, no `/sys/fs/bpf` `og_v2` entries, no leftover phase5a/work dirs). |
| Master numbers manifest | `docs/receipts/v2/phase5/paper-numbers-manifest.md` (receipt inventory R1-R16, per-section receipt keys, exact values and honesty lists; maps each paper section/table/figure to its receipt fields). |
| Phase 6 manuscript audit, build and non-regression | Phase 6 receipts written by the primary-agent verification step under `docs/receipts/v2/phase6/`: `tex-audit-receipt.txt` (auditor stdout with `--log`), `latex-build-receipt.txt` (Tectonic build and log scan), `nonregression-receipt.txt`, `phase6-summary.md`. Page counts and typography/log-hygiene numbers are reported there and not duplicated here. |

## 4. Verification commands

Run from the repository root in the WSL2/Linux environment (Python 3.12.3;
`python3` is that interpreter). On the native Windows host use `python`
instead of `python3`. Commands are read-only with respect to tracked
repository files except the optional regeneration commands marked below,
which write artifacts and receipts (including tracked files).

One-line static manuscript audit (Phase 6, with build-log hygiene) and
tests:

```
python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib --log docs/receipts/v2/phase6/tectonic-main.log
python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib
python3 -m pytest tests/v2/test_phase5b_paper.py -v
python3 -B tests/v2/test_phase5b_paper.py
```

The `--log` path is the Tectonic build log written for the Phase 6 build
receipt (`docs/receipts/v2/phase6/tectonic-main.log`); without `--log` the
auditor skips the log-hygiene checks and prints `log_checks: skipped`.

Figure/artifact tests and integrity checks:

```
python3 -B tests/v2/test_phase5_figures.py
python3 scripts/v2_gen_abi_hash.py --check
python3 control_plane/v2/abi_v2.py --check
```

Optional regeneration (writes files, including tracked artifacts and
receipts; requires root / WSL2 BPF or NetNS where noted; see section 5):

```
sudo python3 -B scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness
python3 scripts/v2_phase5_make_figures.py
sudo python3 -B tests/v2/test_phase4b2_live_redteam.py
python3 scripts/cross_layer_audit.py
```

Note that `python3 scripts/cross_layer_audit.py` is not read-only: it
overwrites the tracked receipts
`docs/receipts/phase7f-cross-layer-audit.json` and
`docs/receipts/phase7f-cross-layer-audit.txt`. Restore them afterward with
`git checkout -- docs/receipts/phase7f-cross-layer-audit.json docs/receipts/phase7f-cross-layer-audit.txt`
unless the regenerated output is intended to be kept.

Notes:

- The TeX auditor checks: label/ref structure (dangling refs, duplicate
  labels), citation keys vs BibTeX keys, all `\includegraphics` targets
  resolved relative to the directory of the `.tex` file (and all six
  expected figure stems included as PDFs), anti-Paperware lexical terms
  allowed only under same-sentence negation, literal TODO/PLACEHOLDER/XXX
  markers, receipt-backed headline numbers read from R1-R4, R10, R12, the
  Phase 6 main-body internal-jargon rule and (with `--log`) LaTeX build-log
  hygiene. It exits 0 only if every check passes and prints
  `PHASE5B_TEX_AUDIT: PASS`.
- Main-body internal jargon: text from `\begin{document}` up to the earliest
  of `\appendices`, `\bibliography{` or `\bibliographystyle{` must not
  contain `Phase 4A`, `Phase 4B`, `Phase 4C`, `Phase 5A`,
  `Anti-Paperware` or `docs/receipts/` (case-insensitive; TeX comments and
  `\includegraphics` asset paths are excluded). Material after the cutoff
  (References and Appendices A-D) is allowed. The report prints
  `main_body_jargon_occurrences (N): [...]` under
  `-- main-body internal jargon --`, and `--json` adds
  `main_body_jargon_count` and each occurrence.
- With `--log PATH` (e.g.
  `docs/receipts/v2/phase6/tectonic-main.log`), log hygiene requires 0
  LaTeX errors (lines starting with `!`), 0 undefined reference/citation
  lines, 0 `Overfull \hbox` lines, 0 `Font shape ... undefined` lines, at
  most 30 `Underfull \hbox` lines, reports `Output written on ... (N pages`,
  and parses `PHASE6_REFERENCES_START_PAGE` from the log with
  `main_body_pages = references_start_page - 1`. The marker must be present
  and `<= 14`; a missing/unreadable log file is a structured failure with a
  nonzero exit, and without `--log` the report prints `log_checks: skipped`.
- `tests/v2/test_phase5b_paper.py` runs the auditor on the real manuscript,
  checks the auditor rejects an injected broken manuscript in a temporary
  directory, independently re-reads R10/R12 (and R2 live anchors) for the
  same key values/tokens, and checks frozen `paper/` files against
  `ad7eeb4` when git is available. Its Phase 6 cases cover the clean
  main-body jargon count and text heading, all six jargon patterns flagged
  before the cutoff and allowed after `\appendices` / `\bibliography{`
  (comments and `\includegraphics` paths ignored), and log hygiene on a
  clean synthetic log (12 pages, marker 11, 2 Underfull lines), a defective
  log, a missing marker and a missing log path.
- `scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness` is the
  root WSL2 command recorded for the Phase 5A stats; the harness binary
  `/tmp/og_4c_harness` is an external build artifact (built per R3) and is not
  stored in the repository. The optional figure rebuild reads the on-disk
  receipts and does not require root.

## 5. Offline versus root/WSL2 reproduction and honesty notes

Reproducible offline (no root, no BPF, no network namespace):

- static TeX audit (`scripts/v2_phase5b_audit_tex.py`);
- `tests/v2/test_phase5b_paper.py` and `tests/v2/test_phase5_figures.py`
  (the latter reads the existing stats receipts and figure artifacts);
- ABI hash checks (`scripts/v2_gen_abi_hash.py --check`,
  `control_plane/v2/abi_v2.py --check`) and `scripts/cross_layer_audit.py`;
- figure regeneration from the on-disk receipts via
  `python3 scripts/v2_phase5_make_figures.py`.

Requires root / WSL2 BPF / NetNS:

- regenerating the 10-trial latency and T4 5+5 statistics with
  `sudo python3 -B scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness`
  (requires a built harness at that path and the WSL2 BPF environment);
- re-running the live red-team/plumbing suite with
  `sudo python3 -B tests/v2/test_phase4b2_live_redteam.py` (NetNS veth,
  generic XDP attach, clsact TC).

Boundaries that must not be overstated:

- No native-NIC, bare-metal XDP, line-rate or hardware Mpps measurement
  exists in this receipt set; latency numbers are generic-path
  `BPF_PROG_TEST_RUN` ns/pkt and live numbers are WSL2 NetNS veth functional
  counters (Rules 7 and 9).
- T4 5+5 is one stalled bidirectional trial away from a clean split (4/5
  bidir completed vs 5/5 RX-only; paired median `0`, mean `50,491.2`, max
  `252,456`); it supports no defense-benefit, loss, or mode-superiority
  claim.
- EoT results are offline frozen-model sampled stresses (Table 7 n=1,200
  min-of-5; the separate full-run draw is n=3,000), not live ASR measurements.
- No per-flow FPR exists for R1; only packet-level `0.219178` (`16/73`) and
  request-level `0.1538` (`2/13`) are recorded (R2
  `r1.benign_hard_negative_budget.*`).
- The Phase 5B worker that added this guide, the auditor and the tests ran
  only `py_compile` as an execution check; its primary-agent receipts are
  under `docs/receipts/v2/phase5b/`. The Phase 6 revision of the auditor,
  tests and this mapping was likewise made without running Tectonic, a
  benchmark, NetNS/XDP or a git mutation; the Phase 6 primary-agent
  audit/build/non-regression receipts are under
  `docs/receipts/v2/phase6/` (`tex-audit-receipt.txt`,
  `latex-build-receipt.txt`, `nonregression-receipt.txt`,
  `phase6-summary.md`). Run the commands above to reproduce the checks in
  the primary-agent verification step.
