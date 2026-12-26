# OrthoGuard-XDP v2-next — Phase 5A Stage 4 Master Evidence-to-Paper Numbers Manifest

Compiled read-only by Track B (`og-work-impl-b`) on 2026-12-26 from receipts
already on disk; **no build, rescore, benchmark, NetNS/XDP execution, test
run or git commit was performed for this manifest**. Every number below is
copied from the named receipt field; the source path + key is given for
each. This manifest maps the v2-next evidence set
(`phase4c`, `phase4a2`, `phase4b3`, `phase5`) onto planned manuscript
sections/tables/figures. No v2-next manuscript exists on disk yet; section
names below are the paper section slots this evidence feeds (honesty note
in §12). This revision is the v2-next Phase 5A audit round-1 fix: the
figures were rebuilt (`figures-build-receipt.txt` `2026-12-26T00:27:41Z`,
same 12 files/sizes) and non-regression was regenerated
(`nonregression-receipt.txt` `2026-12-26T00:39:51Z`, pytest 15 passed in
1.42s, plain runner 15 passed / 0 skipped / 0 failed); the tau_2
calibration, Pillar 1 macro-vs-balanced split, R6 Before seen/parsed,
Tier-1 view keys, and offload wording below are the current on-disk
receipt values.

Environment recorded in the receipts: Linux
`6.18.58.1-microsoft-standard-WSL2` (`x86_64`), Python `3.12.3`, clang
`18.1.3`, gcc `13.3.0`. All live/bench measurements are WSL2 NetNS veth
generic-XDP ingress + clsact-TC egress or `bpf_prog_test_run` on that same
generic path; **no native-XDP, line-rate, or Mpps claim is made anywhere**
(Rules 7 and 9; `docs/receipts/v2/phase4c/live-redteam-metrics.json`
`environment.honesty`; `docs/receipts/v2/phase5/latency-10trial-stats.json`
`environment.honesty`).

## 0. Receipt inventory (all paths exist on disk)

SHA-256 prefixes are 16 hex chars of the file bytes at compile time; they
are an integrity aid, not a receipt claim.

| id | path | keys / role | sha256[:16] |
|---|---|---|---|
| R1 | `docs/receipts/v2/phase4c/phase2-errata-rescore.json` | rescore: `table4_flow_cascade_and_operating_curve`, `table6_modern_scorecard`, `table7_eot_salt_aware`, `frozen_model_load`, `inputs`, `splits`, `honesty_list` | `823504752af5d7d9` |
| R2 | `docs/receipts/v2/phase4c/live-redteam-metrics.json` | live R1–R7 + T4: `r1`–`r7`, `t4`, `tier1_leaf_class_provenance`, `shipped_thresholds`, `environment` | `1178feb7f6b196b9` |
| R3 | `docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt` | build/verifier/harness/test-run/bench log | `85a99fdcdbbe8149` |
| R4 | `docs/receipts/v2/phase4c/c-parity-receipt.txt` | C vs Python parity text | `a97daa15d85e2a46` |
| R5 | `docs/receipts/v2/phase4c/nonregression-receipt.txt` | non-regression / ABI / audit | `761277eed7871af8` |
| R6 | `docs/receipts/v2/phase4c/cleanup-receipt.txt` | cleanup | `1ea17f98d2c849c4` |
| R7 | `docs/receipts/v2/phase4a2/phase2-full-run-eval.json` | bakeoff/LODO/gates: `pillar1`–`pillar6`, `quality_gates`, `phase2c_*`, `teacher` | `36ce3764d2d5cd57` |
| R8 | `docs/receipts/v2/phase4b3/live-redteam-metrics.json` | **Before** live R1–R7 (no `t4` key) | `cb7ffbec552ecad1` |
| R9 | `docs/receipts/v2/phase4b3/phase2-errata-rescore.json` | **Before** rescore (numeric fields identical to R1; only metadata differs) | `b3e2a0bd1b603e85` |
| R10 | `docs/receipts/v2/phase5/latency-10trial-stats.json` | latency 10-trial stats (`stats`, `checks`, `environment`, `method`) | `c0216da8c460550a` |
| R11 | `docs/receipts/v2/phase5/latency-10trial-receipt.txt` | latency 10-trial receipt text (`STATS` lines, `TRIAL 1..10`) | `4b00d2cd1f21afe2` |
| R12 | `docs/receipts/v2/phase5/t4-5trial-stats.json` | T4 5+5 trial stats (`stats`, `checks`, `method`, `trials`) | `c3a6cd58e6552979` |
| R13 | `docs/receipts/v2/phase5/t4-5trial-receipt.txt` | T4 5+5 receipt text (`TRIAL 1..10`, `PAIR 1..5`, `STATS`) | `609837e32d25021d` |
| R14 | `docs/receipts/v2/phase5/figures-build-receipt.txt` | figures build receipt (FIG1–FIG6, sizes, rc=0) | `1f29891dadf86ef4` |
| R15 | `docs/receipts/v2/phase5/nonregression-receipt.txt` | Phase 5A tests / ABI / cross-layer audit / frozen surface (`2026-12-26T00:39:51Z`) | `e0a8224ea7270ebc` |
| R16 | `docs/receipts/v2/phase5/cleanup-receipt.txt` | cleanup | `e9b24e4bafdcf9c2` |

Supporting on-disk context: `docs/receipts/v2/phase4c/phase4c-summary.md`,
`docs/receipts/v2/phase4a2/phase4a2-summary.md`,
`docs/receipts/v2/phase4b3/phase4b3-summary.md`,
`scripts/v2_phase5_stats_bench.py`, `scripts/v2_phase5_make_figures.py`,
`tests/v2/test_phase5_figures.py`, `tests/v2/test_phase4b2_live_redteam.py`,
`docs/project-memory.md`.

---

## 1. Abstract / §1 Introduction — headline numbers

| claim in paper | value | source path | key |
|---|---|---|---|
| corpus rows / splits | 1,021,190; train 706,659 / cal 102,310 / test 205,608 | R1 (`phase2-errata-rescore.json`) | `run.rows_loaded`, `splits.train_rows`, `splits.cal_rows`, `splits.test_rows` |
| rescore wall / RSS | 113.1 s / 1223.7 MB | R1 | `run.wall_s`, `environment.rss_mb` |
| frozen model load | 10 models, weights only, byte-exact OGM2 round trip (`gbdt`,`mlp`) | R1 | `frozen_model_load.source`, `frozen_model_load.container_verification.gbdt`, `.mlp` |
| headline cascade (strict Tier-2, tau_05=-2965, tau_2=558) | flows 200,051; recall 0.648641; F1 0.784707; overall FPR 0.031073; PR-AUC 0.996316; short-flow recall 0.625780; short-flow FPR 0.029350; clean-non-MAWI FPR 0.103628 | R1 | `table4_flow_cascade_and_operating_curve.headline_cascade.*` (`flows`,`recall`,`f1`,`fpr`,`pr_auc`,`short_flow_recall`,`short_flow_fpr`,`clean_non_mawi_fpr`) |
| per-CIA-family recall (A/C/I) | 0.879948 / 0.454760 / 0.605439 (n 65,805 / 69,872 / 38,757) | R1 | `table4_flow_cascade_and_operating_curve.headline_cascade.per_cia_family_recall.{1,2,3}.recall` |
| modern scorecard | 22 populated scenarios; compound attack rate 0.580219, compound benign FPR 0.003138 | R1 | `table6_modern_scorecard.populated_scenarios`, `.compound.any_modern_attack_rate`, `.compound.any_modern_benign_fpr` |
| EoT B4, OG-Bidir salt-unaware detection at threshold | 0.870000 (salt-known 0.875000) | R1 | `table7_eot_salt_aware.B4.models.og_v2_gbdt_mtd.salt_unaware.det_rate_adv_at_thr`, `.salt_known.det_rate_adv_at_thr` |
| quality gates | 5/6 PASS (gate2 cascade recall FAIL: 0.61089 < 0.65) | R7 (`phase2-full-run-eval.json`) | `quality_gates.gates_passed`, `.gates_total`, `.gates.gate2_cascade_recall.recall`, `.target`, `.verdict` |
| live kernel latency (10 trials, generic path) | medians ns/pkt: `entry_cached_drop` 45, `entry_cached_pass(amortized)` 53.5, `tier05` 44.5, `tier1_clear_benign` 26, `tier1_to_t2_gbdt_mtd` 202.5, `tier1_to_t2_tinymlp` 1206, `tc_egress` 29 | R10 | `stats.<path>.median` |
| verifier processed insns at load | 37,729 / 1,925 / 483 / 4,614 / 32,361 / 487 | R3 | `program[0]`..`program[5]` summary lines; see §4 |
| C vs Python parity | 10 models × 20,000 rows = 200,000 comparisons, 0 mismatches, PASS | R4 | receipt lines `TOTAL comparisons=200000 mismatches=0`, `C_PARITY: PASS`; R1 `frozen_model_load.c_parity` |

---

## 2. §2 Background and Threat Model (qualitative)

No measured numbers are introduced in this section. The environment
constraint and non-goals come from: `docs/project-memory.md` §1/§2 and the
`environment.honesty` strings in R2 (`...functional red-team/plumbing suite
only, no native-XDP, Mpps or latency claim (project-memory Rules 7 and 9)`)
and R10 (`...NOT native-XDP hardware, line-rate, or Mpps (project-memory
Rule 9)`). Do not cite hardware/line-rate claims here.

---

## 3. §3 Architecture — shipped routing / thresholds / gates

| claim | value | source path | key |
|---|---|---|---|
| shipped thresholds (live) | `tau_05=-2965`, `tau_2=558`, `tau_2_mlp=599` | R2 | `shipped_thresholds`; source `shipped_thresholds_source` = `/mnt/c/OrthoGuard-XDP/common/og_models_v2_exported.h` |
| shipped thresholds (5-trial T4) | same -2965 / 558 / 599 | R12 | `shipped_thresholds`; `shipped_thresholds_source` |
| Tier-1 leaf-class routing (exact 3-state, no tau_2 gray band) | vector length 64; `CLEAR_ATTACK` leaves `[23,29,39]`; `CLEAR_BENIGN` `[17]`; 60 `ESCALATE` | R2 | `tier1_leaf_class_provenance.length`, `.clear_attack_indices`, `.clear_benign_indices`, `.values`, `.kernel_routing`, `.source` |
| Tier-1 clear-attack demotion rule | CLEAR_ATTACK requires zero benign collisions in both clean public cal benign (all stages: `n_extra_clean_public_benign_collision_rows` 12149 + `n_clean_public_cal_benign` 117 = `n_clean_public_benign_collision_cal` 12266) and modern cal benign (`n_modern_cal_benign` 304); colliding leaf demoted to ESCALATE: 4→3 CLEAR_ATTACK leaves (`n_clear_attack_leaves_before`=4, `_after`=3, `_demoted`=1); recorded collision rows 16 clean-public (`clear_attack_benign_collision_rows`=`clear_attack_clean_benign_collision_rows`=16) / 0 modern (`clear_attack_modern_benign_collision_rows`=0); exported `clear_attack_benign_fpr` 0.0 | R1 (`frozen_model_load.recalibrated_not_retrained.tier1_views.*`); rule text `docs/receipts/v2/phase4b3/phase4b3-summary.md` §1.1 | `n_extra_clean_public_benign_collision_rows`, `n_clean_public_cal_benign`, `n_clean_public_benign_collision_cal`, `n_modern_cal_benign`, `n_clear_attack_leaves_before`, `n_clear_attack_leaves_after`, `n_clear_attack_leaves_demoted`, `clear_attack_benign_collision_rows`, `clear_attack_clean_benign_collision_rows`, `clear_attack_modern_benign_collision_rows`, `clear_attack_benign_fpr` |
| exported Tier-1 views (training-time, NOT holdout) | `offload_benign` 0.2479, `attack_escape` 0.0, `clear_attack_benign_fpr` 0.0, `n_clear_benign_leaves` 1 | R1 | `frozen_model_load.recalibrated_not_retrained.tier1_views.offload_benign`, `.attack_escape`, `.clear_attack_benign_fpr`, `.n_clear_benign_leaves` |
| spec reattach | 10 models, mapping `export_order`, ABI sha256 `47c3eec2...df93390c` | R1 | `frozen_model_load.specs_reattach.found`, `.n_models_in_specs`, `.mapping`, `.abi_sha256` |
| rescore threshold source | `threshold_source: spec`, `tier1_views_source: spec` | R1 | `frozen_model_load.recalibrated_not_retrained.threshold_source`, `.tier1_views_source` |
| exported model bundle | 10 models, 28,764 bytes | R7 | `exported_models.models` (len 10), `.total_bytes` |
| operator-authorized depth exception (explanatory note only) | shipped Tier-1 tree is depth 5 (`OG_V2_T1_MAX_DEPTH 5`) vs Rule 2 depth<=4; operator-authorized in Phase 2M-1 | `docs/receipts/v2/phase4a2/phase4a2-summary.md` §"Operator-authorized exceptions" | summary text (not a JSON receipt field) |

---

## 4. §4 Implementation and Integer Parity — verifier / harness / C-parity

All numbers from R3 (`docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt`,
`date_utc: 2026-12-25T22:46:02Z`, `header_sha256:
3d45a4f7d3ef04a82588d5092947b4abb5673e701c1ffa1a983ee68d75be8fa2`,
`abi_hash: a9649ba60e996bd71ea931013f8c576f463338411e2d6ab00f6acd816450d5cc`):

| paper item | value | source path | receipt location |
|---|---|---|---|
| builds rc1..rc4 | 0, 0, 0, 0 (XDP clang, TC clang, gcc `og_v2_ctl`, gcc harness) | R3 | `rc1=0`..`rc4=0` lines |
| verifier programs | 6 programs: `xdp_og_v2_entry`, `xdp_og_v2_t05`, `xdp_og_v2_tier1`, `xdp_og_v2_gbdt`, `xdp_og_v2_mlp`, `tc_og_v2_egress` | R3 | `== verifier summary ==` / load-log `libbpf: prog '...'` lines |
| processed instructions (limit 1,000,000) | 37,729 / 1,925 / 483 / 4,614 / 32,361 / 487 | R3 | `processed N insns (limit 1000000)` lines; `program[0..5]: verified insns=` lines |
| peak/state quality | max_states_per_insn 15/1/0/1/26/1; total_states 1686/124/28/283/274/24 | R3 | same `processed ...` lines |
| harness totals | 5,264 checks, 0 failures; `HARNESS: PASS`; `harness_rc=0` | R3 | `== summary: 5264 checks, 0 failures ==`, `HARNESS: PASS`, `harness_rc=0` |
| `og_stats_map` (CPU 0) | pkts_seen=200415, pkts_parsed=200415, malformed=0, flows=58; t05=52, t1=3141, t2g=100008, t2m=100003, periodic=3132; block=100022, pass=500393, cache_hits=196961, tailcall_fail=0; egress pkts=100071, bytes=2403564, drop=4 | R3 | `== og_stats_map (CPU 0) ==` block |
| single-run TEST_RUN bench (diagnostic; not the 10-trial paper numbers) | ns/pkt repeat=100000: entry_cached_drop 49, entry_cached_pass(amortized) 61, tier05 116, tier1_clear_benign 30, tier1_to_t2_gbdt_mtd 234, tier1_to_t2_tinymlp 1277, tc_egress 30 | R3 | `-- BPF_PROG_TEST_RUN benchmark ... --` lines |
| honesty note | generic-path WSL2, NOT native line rate (Rule 9) | R3 | `NOTE: ...` line; R10 `environment.honesty` |
| C vs Python parity | 10 models × 20,000 rows, all mismatches=0; TOTAL comparisons=200,000 mismatches=0; `C_PARITY: PASS` | R4 (`c-parity-receipt.txt`) | `parity_csv rows=20000 models=10`, per-model lines, `TOTAL ...`, `C_PARITY: PASS` |
| parity embedded in rescore | each model `rows=20000`, `mismatches=0` | R1 | `frozen_model_load.c_parity.rows_per_model`, `.models.<name>.rows`, `.mismatches` |
| non-regression (Phase 4C) | pytest/plain suites: 9/19/33/7(+1 skip)/4/2/2 passed, 0 failed, rc=0; ABI `47c3eec2...df93390c` PASS both files; `FEATURE_NAMES=30`; `cross_layer_audit` 10/10 PASS; post-QA re-verification 2 passed (live-redteam) | R5 (`nonregression-receipt.txt`) | suite headers `SUMMARY:`, `ABI_HASH_CHECK: PASS`, `OVERALL: PASS (10/10 checks passed)`, `post-QA-fix re-verification` block |
| non-regression (Phase 5A) | `date_utc 2026-12-26T00:39:51Z`; pytest `15 passed in 1.42s` (rc=0); plain runner `15 passed, 0 skipped, 0 failed` (rc=0); ABI hash check PASS; `ABI_V2_CHECK: PASS` (`FEATURE_NAMES=30`); cross-layer audit 10/10 PASS; frozen surface empty vs `fac2969`; no tracked artifacts | R15 (`docs/receipts/v2/phase5/nonregression-receipt.txt`) | lines 1–82 (pytest 4–29, plain 30–47, ABI 48–60, audit 61–65, frozen/status 66–82) |
| cleanup (Phase 4C / Phase 5A) | no `og_v2` netns entries, no `/sys/fs/bpf` `og_v2` entries, no leftover work dirs | R6; R16 (`docs/receipts/v2/phase5/cleanup-receipt.txt`) | receipt text lines |

---

## 5. §5 Methodology — data, splits, seeds, measurement definitions

| item | value | source path | key / line |
|---|---|---|---|
| corpus loaded | 1,021,190 rows from 180/180 shards; effective cap 3,200,000; train 706,659 / cal 102,310 / test 205,608 | R1 | `run.rows_loaded`, `inputs.n_shards_used`, `inputs.n_shards_available`, `inputs.effective_row_cap`, `splits.*` |
| cap definition | dataset caps dict (e.g. `iot23_stratosphere` 600000, `kaggle_attack_scenarios`/`dos_pcaps`/`kitsune`/`tii_ssrc_23` 500000, `kaggle_dns_tunneling` 150000) | R1 | `inputs.dataset_caps.*` |
| modern split routing | `og_modern_cia`: heldout_eval_test_flows 2349, train_pool_train_flows 2625, train_pool_cal_flows 672, unrouted 0, flow overlaps all 0 | R1 | `splits.modern_split_routing.*`; R7 `phase2c_modern_split_routing.*` |
| modern hard-negative upweight | upweight 1.5, train_rows 603 on 5 prefixes, heldout_eval rows never used 498, cal_rows_in_tau 138 (legacy in-tau count; current key `n_cal_hard_neg_rows=0`) | R7; R1 | R7 `modern_hard_negative_upweight.*`; R1 `frozen_model_load.recalibrated_not_retrained.n_cal_hard_neg_rows` |
| teacher backends | `["lightgbm","sklearn_histgb"]` (xgboost unavailable) | R7 | `teacher.backends` |
| balanced diagnostic cohort | n=198,267, pos=179,084 | R7 | `pillar1_within_dataset_temporal_holdout.balanced_diagnostic_cal_golden_benign_vs_test_attack.*.n`, `.pos` |
| live testbed environment | WSL2 6.18.58.1, generic XDP + clsact TC, no native/Mpps | R2 | `environment.*` |
| latency method | 10 independent harness invocations, `--bench-repeat 100000`, 7 paths, units ns/pkt, linear-interpolated percentiles (Hyndman–Fan type 7), statistics n/min/median/mean/p95/IQR/max (+p25/p75) | R10 | `method.trials`, `.repeat`, `.paths`, `.units`, `.percentile_method`, `.statistics`, `.aux_statistics` |
| latency environment/artifacts | harness sha256 `a4f0b230...d40f0`, xdp sha256 `0bd76b04...6ce79c1`, tc sha256 `9775691e...966a4a` | R10 | `environment.harness_sha256`, `.xdp_sha256`, `.tc_sha256` |
| T4 5+5 method | 5 trials per mode (10 total); alternating single-mode pair order (bidir then rx_only per pair), fresh `RedTeamTestbed` + attach + detach + teardown per trial; generator `exfil_sustained` from `tests/v2/test_phase4b2_live_redteam.py`; args `--mode exfil_sustained --count 260 --payload 1024 --ping-every 16 --interval 0.0 --sock-timeout 2.0`; teardown_per_trial true | R12 | `method.trials_per_mode`, `.trials_total`, `.modes`, `.mode_execution`, `.teardown_per_trial`, `.generator_module`, `.generator_client_mode`, `.generator_args` |
| T4 statistics | min/median/mean/p95/IQR/max (+n/p25/p75), Hyndman–Fan type 7 | R12 | `method.statistics`, `.aux_statistics`, `.percentile_method` |

---

## 6. §6 Evaluation — RQ1: offline bakeoff / scorecard / LODO (R7 + R1/R9)

R7 (`docs/receipts/v2/phase4a2/phase2-full-run-eval.json`) identity:
`rows_total=1021190`, `train_rows=706659`, `cal_rows=102310`,
`test_rows=205608`, `abi_sha256=47c3eec2...df93390c`. This is the full-run
eval behind `pillar1`–`pillar6`; R1 is the Phase 4C errata rescore.

### 6.1 Quality gates (R7)

| gate | verdict | value | key |
|---|---|---|---|
| gate1_tier1 | PASS | offload_rate 0.2479; attack_escape_rate 0.0 | `quality_gates.gates.gate1_tier1.*` |
| gate2_cascade_recall | **FAIL** | recall 0.610890 vs target 0.65; f1 0.758183; short_flow_recall 0.584688; tiers `fallback_any 0.002`, `no_decision 0.0061`, `tier05 0.4573`, `tier05_short 0.4795`, `tier1_fastdrop 0.0393`, `tier1_fastpass 0.0002`, `tier2 0.0157` | `quality_gates.gates.gate2_cascade_recall.*` |
| gate3_tinymlp | PASS | balanced_auc 0.944527; kaggle_dos_pcaps_auc 0.954461; float32−int8 AUC delta 0.007168; parity_mismatches 0 | `quality_gates.gates.gate3_tinymlp.*` |
| gate4_public_lodo | PASS | folds_nonnull 6 (target 6); macro_roc_auc_teacher 0.821125 | `quality_gates.gates.gate4_public_lodo.*` |
| gate5_modern_scorecard | PASS | populated_scenarios 22 (target 12) | `quality_gates.gates.gate5_modern_scorecard.*` |
| gate6_eot | PASS | null_cells 0; B4 salt_unaware det 0.868667; B4 salt_known det 0.872; prior_det 0.201 | `quality_gates.gates.gate6_eot.*` |
| totals | 5/6 PASS | | `quality_gates.gates_passed`, `.gates_total` |

Caution for the paper: R7 `phase2c_end_to_end_flow_cascade` reports recall
0.610890 / f1 0.758183 before the Phase 4B-2/4B-3 changes; the final
rescore (R1) reports 0.648641 / 0.784707, and the **Before** rescore R9
(`phase4b3/phase2-errata-rescore.json`) is numerically identical to R1
(only `command`, `generated_utc`, `run.wall_s` 97.4→113.1,
`environment.rss_mb` 1247.6→1223.7 differ). A Before→After delta for the
rescore headline must not be claimed.

Gate 1 offload caveat: R7 `quality_gates.gates.gate1_tier1.offload_rate`
0.2479 is the exported training-time views/spec value (same 0.2479 in R1
`frozen_model_load.recalibrated_not_retrained.tier1_views.offload_benign`),
whereas R1 `table6_modern_scorecard.tier1_holdout_metrics.offload_benign`
(all-stage test split) is 0.001621 with
`gate1_criteria_on_test_split.offload_gt_0.15=false`; the Tier-1-eligible
stage-3/4 cohort (`gate1_eligible_stage34`) is 0.166667 with
`gate1_criteria.offload_gt_0.15=true`. Cite each cohort with its key and do
not conflate them.

### 6.2 Table 4 — flow cascade and operating curve (R1; Before R9 identical)

Headline (R1) — all values at `table4_flow_cascade_and_operating_curve.headline_cascade`:

- flows 200051; recall 0.648641; F1 0.784707; overall FPR 0.031073;
  PR-AUC 0.996316; short-flow recall 0.62578; short-flow FPR 0.02935;
  clean-non-MAWI FPR 0.103628.
- thresholds: `tau_05 -2965`, `tau_2 558`, `tau_2_short null`,
  `strict_tier2 true`, `tier2_model "og_v2_gbdt_mtd"`.
- per-CIA-family recall: 1 (A) 0.879948 n=65805; 2 (C) 0.45476 n=69872;
  3 (I) 0.605439 n=38757.
- tier_stats: `fallback_any` attacks 791/caught 791/flows 833;
  `no_decision` 1055/0/1199; `tier05` 102057/102057/102810;
  `tier05_short` 60458/225/85097; `tier1_fastdrop` 1392/1392/1392;
  `tier1_fastpass` 1/0/40; `tier2` 8680/8680/8680.
- tau_2 calibration (`headline_cascade.tau_2_calibration`):
  `cal_fpr_at_tau 0.008547`, `n_cal_benign_stage12 12149`,
  `n_cal_benign_stage34 117`, `n_cal_benign_excluded_modern 304`,
  `n_cal_modern_benign_guard 304`, `target_fpr 0.015`, `tau_2 558`,
  `tau_2_mlp 599`,
  `tau_sum -1.1457794715664145`, `tau_sum_cal_fpr 0.01317`,
  `tau_tie null`, `sum_scale [4692.585076, 3656.128722]`.

Operating curve `table4_flow_cascade_and_operating_curve.operating_curve_strict_tier2` (tau_05=2384, tau_05_cal_fpr 0.002963 in every target; all `strict_tier2=true`):

| target | target_cal_fpr | model | recall | f1 | overall_fpr | short_flow_recall | clean_non_mawi_fpr | tau_2 | tau_2_cal_fpr |
|---|---|---|---|---|---|---|---|---|---|
| 0.5pct | 0.005 | og_v2_gbdt_mtd | 0.576195 | 0.730898 | 0.003279 | 0.567143 | 0.012046 | 1974 | 0.0 |
| 0.5pct | 0.005 | og_v2_nomtd | 0.578901 | 0.733072 | 0.003279 | 0.567143 | 0.012046 | 1828 | 0.0 |
| 0.5pct | 0.005 | tiny_mlp_int8 | 0.574871 | 0.729826 | 0.003357 | 0.567143 | 0.012046 | 605 | 0.0 |
| 1.0pct | 0.01 | og_v2_gbdt_mtd | 0.58977 | 0.741732 | 0.003279 | 0.567143 | 0.012046 | 558 | 0.008547 |
| 1.0pct | 0.01 | og_v2_nomtd | 0.592253 | 0.74369 | 0.003318 | 0.567143 | 0.012046 | 13 | 0.008547 |
| 1.0pct | 0.01 | tiny_mlp_int8 | 0.574876 | 0.729831 | 0.003357 | 0.567143 | 0.012046 | 599 | 0.008547 |
| 1.5pct | 0.015 | og_v2_gbdt_mtd | 0.58977 | 0.741732 | 0.003279 | 0.567143 | 0.012046 | 558 | 0.008547 |
| 1.5pct | 0.015 | og_v2_nomtd | 0.592253 | 0.74369 | 0.003318 | 0.567143 | 0.012046 | 13 | 0.008547 |
| 1.5pct | 0.015 | tiny_mlp_int8 | 0.574876 | 0.729831 | 0.003357 | 0.567143 | 0.012046 | 599 | 0.008547 |
| 2.0pct | 0.02 | og_v2_gbdt_mtd | 0.593955 | 0.745029 | 0.003357 | 0.567143 | 0.012046 | -142 | 0.017094 |
| 2.0pct | 0.02 | og_v2_nomtd | 0.592436 | 0.743835 | 0.003318 | 0.567143 | 0.012046 | -15 | 0.017094 |
| 2.0pct | 0.02 | tiny_mlp_int8 | 0.574894 | 0.729845 | 0.003357 | 0.567143 | 0.012046 | 588 | 0.017094 |

(`key`: `...operating_curve_strict_tier2.<target>.models.<model>.<field>`).
Other Table 4 blocks: `per_dataset_recall.<dataset>.*` (e.g.
`og_modern_cia` recall 0.504404, caught 859/1703 attacks over 2349 flows;
`kaggle_kitsune` recall 0.104113; `iot23_stratosphere` 0.996052;
`kaggle_dns_tunneling` and `mawi_benign` attacks 0 / recall null);
`per_cia_family_recall.*`. (These are the Phase 4C rescore values; the
earlier R7 `phase2c_end_to_end_flow_cascade.per_dataset_recall` values
differ, e.g. `og_modern_cia` 0.027011, and must not be mixed into the
Table 4 citation.)

### 6.3 Table 6 — modern holdout scorecard (R1; Before R9 identical values)

`table6_modern_scorecard` (tau_05 -2965, tau_2 558, e2e_rule
`"cascade: t05 > t05_thr OR mtd > tau_2 OR tier1 CLEAR_ATTACK"`):

- `populated_scenarios` 22; `compound.any_modern_attack_rate` 0.580219;
  `compound.any_modern_benign_fpr` 0.003138.
- `dns_tunnel_vs_cdn`: `tunnel_e2e_rate` 0.990338, `tunnel_tier05_rate`
  0.492754, `cdn_dns_e2e_fpr` 0.002198, `cdn_dns_tier05_fpr` 0.002198,
  `normal_dns_tier05_fpr` 0.0.
- `bulk_exfil_vs_chunked_upload`: `exfil_e2e_rate` 0.086957,
  `chunked_upload_e2e_fpr` 0.090909.
- `compound_and_modern_dos`: slowloris 0.333333, rudy 0.266667,
  slowread 0.0, http2_rapid_reset 0.0, https_c2_beacon 0.0,
  keepalive_mimicry 0.0.
- `extra_regimes`: cred_stuffing_api 0.0, http_sqli_abuse 0.0,
  reverse_shell_dump 0.0, syn_ack_udp_flood 0.918502.
- `portscan_regimes`: fast_recall 0.0, stealth_recall 0.0.
- `keepalive_survival` 1.0 (offline scorecard only; see Honesty Lists).
- `tier1_code_distribution`: `{0:200848, 1:44, 2:4716}`.
- `tier1_holdout_metrics`: n_rows 205608, n_attack 179084, n_benign 26524,
  offload_benign 0.001621, attack_escape 6e-06, clear_attack_benign_fpr
  3.8e-05, clear_attack_tpr 0.026328, n_clear_attack_attack 4715,
  n_clear_attack_benign 1, n_clear_benign_attack 1, n_clear_benign_benign 43;
  `gate1_criteria_on_test_split.offload_gt_0.15=false`,
  `attack_escape_le_0.025=true`;
  `gate1_eligible_stage34` offload_benign 0.166667, attack_escape 6.8e-05,
  clear_attack_benign_fpr 0.0, clear_attack_tpr 0.104461, n_rows 14895,
  n_attack 14637, n_benign 258;
  `by_stage.1..4` offload_benign 0.0 / 0.0 / 0.19697 / 0.066667.
  (Consistent with the Phase 4B-3 summary text that quoted test-split
  all-stage `offload_benign` 0.001621 and eligible stage-3/4 0.166667;
  use the receipt field above.)

### 6.4 Pillar 1–6 (R7) — bakeoff / LODO / diagnostics

| item | value | key (R7 `phase2-full-run-eval.json`) |
|---|---|---|
| Pillar 1 macro ROC-AUC (two-class datasets) | tier0_5 0.854737, vanilla 0.937664, og_v2_gbdt_mtd 0.969103, og_v2_gbdt_mtd30 0.988334, og_v2_nomtd 0.963226, static_gbdt 0.970519, advtrain 0.860346, tiny_mlp_int8 0.876788, tier1_eps0/05 0.606723 | `pillar1_within_dataset_temporal_holdout.macro_roc_auc_two_class_datasets.<model>` (single-class datasets report `alert_rate_at_0` per `.note`) |
| Pillar 1 balanced diagnostic cal-golden-benign vs test-attack ROC-AUC | og_v2_gbdt_mtd 0.979616, og_v2_nomtd 0.979878, og_v2_gbdt_mtd30 0.978729, static_gbdt 0.979473, vanilla 0.972736, advtrain 0.969537, tiny_mlp_int8 0.944527, tier0_5 0.840726, tier1_eps0/05 0.680251 (n 198267, pos 179084) | `pillar1_within_dataset_temporal_holdout.balanced_diagnostic_cal_golden_benign_vs_test_attack.<model>.roc_auc` (`.n`, `.pos`) |
| Pillar 2 public LODO | n_folds 6, n_folds_nonnull 6; macro_pr_auc_teacher 0.98015; macro_recall_at_operating_point_teacher 0.455431; macro_roc_auc_teacher 0.821125; macro_roc_auc_tier0_5 0.586486; quarantine `og_modern_cia excluded from every LODO fold` | `pillar2_public_lodo.n_folds`, `.macro_pr_auc_teacher`, `.macro_recall_at_operating_point_teacher`, `.macro_roc_auc_teacher`, `.macro_roc_auc_tier0_5`, `.quarantine` |
| Pillar 2 per-fold tests | `fold_0` ctu13_full; `fold_1` iot23_stratosphere; `fold_2` kaggle_attack_scenarios; `fold_3` kaggle_dos_pcaps; `fold_4` kaggle_kitsune; `fold_5` kaggle_tii_ssrc_23; teacher/tier0_5 `recall_at_operating_point`, `roc_auc`, `pr_auc`, `f1` | `pillar2_public_lodo.folds.fold_0..5.{lodo_test,teacher.*,tier0_5.*}` |
| Pillar 2 mawi time-disjoint | train_frac 0.7, eval_frac 0.3, flow_overlap 0 | `pillar2_public_lodo.mawi_time_disjoint_split.*` |
| Pillar 3 short vs long | cohorts `short_pkts_1_5` (n 190713, pos 164447) and `long_pkts_ge6`; per-model alert_rate/f1/pr_auc/roc_auc/recall@0.5pct/1pct | `pillar3_short_vs_long.short_pkts_1_5`, `.long_pkts_ge6` |
| Pillar 4 Tier-1 offload/escape | eps0 and eps05 both: offload_benign 0.2479, attack_escape 0.0, clear_attack_benign_fpr 0.0, n_clear_benign_leaves 1, min_samples_leaf 300 | `pillar4_tier1_offload_escape.tier1_eps0.*`, `.tier1_eps05.*` |
| Pillar 5 modern holdout | dns_tunnel_recall 0.498792 (n828/pos828); bulk_exfil_stage4_recall 0.043478 (n23/pos23); cdn_dns_fpr_like 0.0 (n455/pos0); chunked_upload_fpr_like 0.0 (n22/pos0); fast/stealth scan recall 0.0; keepalive_flow_survival 1.0 (target 0.98) | `pillar5_modern_holdout.*` |
| Pillar 6 EoT/parity | eot_budgets B2/B4 min_of_5; sample n_attack 1500, n_benign 1500; estimated_ebpf_ops tier0_5_gbdt 128, expert_gbdt_mtd 128, tiny_mlp_int8 616; parity models 10×20000, mismatches 0 | `pillar6_eot_and_parity.eot_budgets.*`, `.eot_sample.*`, `.estimated_ebpf_ops.*`, `.parity.*` |
| TinyMLP diagnostic | balanced int8 AUC 0.944527 vs float32 0.951695 (abs delta 0.007168, n198267); kaggle_dos_pcaps int8 0.954461 vs float32 0.794256 (abs delta 0.160204, n20653) | `phase2c_tinymlp_quant_diagnostic.*` |
| Stage-1/2 short-flow vs Stage-3/4 deep-flow | n 190713 / 14895; per-model metrics | `phase2c_stage12_short_flow.*`, `phase2c_stage34_deep_flow.*` |

---

## 7. §6 Evaluation — RQ2: white-box EoT salt-aware (Table 7, R1)

Source: R1 `table7_eot_salt_aware` (`statistic min_of_5`, `n_candidates 5`,
sample n_attack 600 / n_benign 600, attack per family 200,
`sample.benign_source "test"`, salt `splitmix64(flow_uid_hash) % 3`
histogram `{0:425, 1:389, 2:386}`, n_sample 1200; threshold calibration
`"1.5% benign FPR on the same min-of-5 statistic over cal benign rows with a
fresh candidate set"`). Budget parameters: B2 `eps_frac 0.15, chaff_max 2`;
B4 `eps_frac 0.35, chaff_max 6`.

| budget | model | det_rate_adv_at_thr | det_rate_clean_at_thr | fpr_adv_at_thr | fpr_clean_at_thr | roc_auc_adv | roc_auc_clean | threshold_cal_1p5 |
|---|---|---|---|---|---|---|---|---|
| B2 | og_v2_gbdt_mtd.salt_known | 0.878333 | 0.878333 | 0.02 | 0.006667 | 0.949151 | 0.954264 | -5355 |
| B2 | og_v2_gbdt_mtd.salt_unaware | 0.875 | 0.875 | 0.026667 | 0.001667 | 0.943646 | 0.951675 | -3569 |
| B2 | og_v2_nomtd | 0.876667 | 0.876667 | 0.026667 | 0.005 | 0.943479 | 0.950869 | -4016 |
| B2 | tiny_mlp_int8 | 0.875 | 0.875 | 0.021667 | 0.0 | 0.932319 | 0.92419 | 145 |
| B2 | static_gbdt | 0.898333 | 0.901667 | 0.021667 | 0.035 | 0.971829 | 0.97044 | -5545 |
| B2 | vanilla | 0.88 | 0.88 | 0.008333 | 0.008333 | 0.941121 | 0.951669 | -5569 |
| B2 | advtrain | 0.756667 | 0.88 | 0.003333 | 0.306667 | 0.838897 | 0.928861 | -5271 |
| B4 | og_v2_gbdt_mtd.salt_known | 0.875 | 0.875 | 0.021667 | 0.0 | 0.945283 | 0.954264 | -4228 |
| B4 | og_v2_gbdt_mtd.salt_unaware | 0.87 | 0.871667 | 0.013333 | 0.001667 | 0.938451 | 0.951675 | -1506 |
| B4 | og_v2_nomtd | 0.876667 | 0.876667 | 0.018333 | 0.001667 | 0.939993 | 0.950869 | -2968 |
| B4 | tiny_mlp_int8 | 0.863333 | 0.853333 | 0.025 | 0.0 | 0.943065 | 0.92419 | 247 |
| B4 | static_gbdt | 0.898333 | 0.901667 | 0.02 | 0.035 | 0.970274 | 0.97044 | -5545 |
| B4 | vanilla | 0.88 | 0.88 | 0.006667 | 0.008333 | 0.937776 | 0.951669 | -5569 |
| B4 | advtrain | 0.758333 | 0.88 | 0.003333 | 0.306667 | 0.850415 | 0.928861 | -5271 |

Keys: `table7_eot_salt_aware.<B2|B4>.models.<model>[.salt_known|.salt_unaware].<field>`.
Cross-check consistency: R1 `consistency_checks.table7_salt_unaware_differs_from_nomtd`
(`salt_unaware_roc_auc_adv 0.938451`, `nomtd_roc_auc_adv 0.939993`,
`salt_unaware_roc_auc_clean 0.951675`, `nomtd_roc_auc_clean 0.950869`,
`differs=true`). This is an **offline frozen-model sampled stress**
(min-of-5, n=1200); no live claim; see Honesty Lists. Note R7
`pillar6_eot_and_parity.eot_budgets` uses a larger independent draw
(n=3000, salt histogram 1041/984/975, attack 1500/benign 1500) whose values
differ slightly (e.g. B4 salt_unaware 0.868667 there vs 0.870000 here); the
two tables are different sample draws and must not be mixed within one
table.

---

## 8. §6 Evaluation — RQ3: live red-team / plumbing R1–R7 (R2; Before R8)

All live numbers: Linux NetNS veth, generic XDP ingress + clsact TC egress
under WSL2 (`environment.honesty`); functional stage counters, **not** a
detection-quality, Mpps, or latency measurement. Shipped thresholds
`-2965 / 558 / 599`; bundle readback matches in every 4C scenario
(`bundle_before`/`bundle_after` or prefixed blocks).

### 8.1 Before→After high-level (After R2; Before R8)

| scenario | key metrics After (R2) | Before (R8) |
|---|---|---|
| R1 benign hard negatives | pkts seen/parsed 73/67; block 16; pass 57; packet block rate 0.219178; requests 13 (11 ok/2 failed, budget 2, failure rate 0.1538); keepalive 11 ok/1 fail (timeout_at ping, 5.485 s); upload 12 chunks/96 rows, final_ping_ok false (timeout_at final_ping, 5.018 s); flows 26, cache 14; egress pkts/bytes/drop 15/78/0; stages periodic 1, t05 26, t1 2, t2g 0, t2m 0 | 79/72; block 6; pass 73; 0.075949; 13 (12 ok/1 failed, budget 2, 0.0769); 11 ok/1 fail (6.124 s); 12/96, final_ping_ok true; flows 26, cache 5; egress 29/0/n/a; stages n/a, 26, 2, 1, 0 |
| R2 modern flood availability | seen/parsed 18408/18408; block 8109; pass 10299; flows 9030, cache 540; egress 9110/20/65; stages periodic 0, t05 8410, t1 107, t2g 107, t2m 0; `server_process_alive` true; raw SYN 9000 attempted/sent/errors 0, unique sports 8383, target port 38775, elapsed 0.202 s; slowloris 30 conns attempted/25 opened, 240 drips attempted/200 sent/5 errors, elapsed 7.789 s; TCP random-dport 320 attempts/320 refused/320 unique (seed 7); UDP 300 sent/300 unique/48 B (seed 11) | workload: 64 short connects (tcp_ok 64), slowloris 4 conns/64 drips/0 errors, 128 UDP; 534/534; block 0; pass 534; flows 70, cache 0; egress 268/0/n/a; stages n/a, 70, 76, 76, 0 |
| R3 confidentiality + Rule-3 ablation | **bidir**: seen/parsed 61/61, block 34, pass 27, flows 49, cache 9, egress 2/0/0, stages periodic 0, t05 49, t1 1, t2g 1, t2m 0; exfil 64 rows/17014 B elapsed 0.019 s. **rx_only**: seen/parsed 69/68, block 0, pass 69, flows 1, cache 0, egress 0/0/0, stages periodic 1, t05 1, t1 2, t2g 2, t2m 0; exfil 64 rows/17014 B elapsed 0.046 s. **DNS tunnel vs CDN**: tunnel block_rate 1.0 (24/24), CDN 0.0 (0/24), diff 1.0; tunnel qname rule `lowercase base32 label 45..63 chars + .exfil.bad.test; fresh socket per query` | bidir seen 116, block 0, pass 116, flows 49; rx_only 68, block 0, pass 68; DNS tunnel 0.0 (0/24), CDN 0.0 (0/24), diff 0.0; egress 66/0/n/a |
| R4 portscan | 41 attempts (40 refused, 1 open port 38775), 41 ports scanned, 40 UDP probes; seen/parsed 214/214; block 38, pass 176; flows 42, cache 37; egress 164/0/0; stages periodic 7, t05 2, t1 8, t2g 8, t2m 0 | 41/40 refused/1 open 42467; 206/206; block 38/pass 168; flows 42/cache 37; egress 73/0/n/a; periodic n/a, t05 2, t1 5, t2g 5, t2m 0 |
| R5 perturbation + salt rotation | rotations 1, reloads 0, new_salt `0x3c6ef372`; keepalive during rotation 23 requests (22 ok/1 failed, rate 0.0435, budget 4); static window 110 pkts, 14 block, rate 0.127273, stages t05 3/t1 5/t2g 3/t2m 0; rotated window 62 pkts, 11 block, rate 0.177419, stages t05 2/t1 3/t2g 2/t2m 0; egress 140/1310/16; perturb clients 24 rows/4420 B/48 chaff, final_ping_ok false both; flows 5/cache 22 | same rotations/reloads/salt/keepalive; static 113 pkts/14 block/0.123894; rotated 62/11/0.177419; egress 140/1016/n/a |
| R6 engine swap | attach 1, engine_swaps 2, reloads 0; history gbdt(slot2)→mlp(slot3)→gbdt(slot2); slots after MLP 3, after GBDT back 2; GBDT window1 t2g 3/t2m 0, window2 2/0, MLP window 0/2; seen/parsed 195/194; flows 9, cache 24; block 27/pass 168; egress 162/1556/0; stages periodic 3, t05 9, t1 10, t2g 5, t2m 2 | seen/parsed 195/194; flows 9/cache 24; block 27/pass 168; egress 163/1524/n/a; GBDT window1 t2g 2/t2m 0, window2 2/0, MLP 0/2; stages periodic n/a, t05 9, t1 9, t2g 4, t2m 2 |
| R7 teardown | clean true; netns_remaining []; bpffs_og_entries_after []; bpffs_dirs []; bpffs_files []; detach_errors []; teardown_errors []; tailcall_fail_by_scenario r1..r6 + t4 both modes all 0 | clean true; lists []; no t4 part |

Key paths: `r1.*`, `r2.*`, `r3.*`, `r4.*`, `r5.*`, `r6.*`, `r7.*` in R2/R8;
e.g. `r1.benign_hard_negative_budget.packet_block_rate`,
`r2.flood_profile`, `r2.raw_half_open_syn_burst`, `r2.slowloris`,
`r2.tcp_random_dport_flood`, `r2.udp_random_dport_flood`,
`r2.components.*`, `r2.stage_summary.*`,
`r3.dns_tunnel_vs_cdn.*`, `r3.rule3_ablation_difference.*`,
`r3.bidir_exfil.client.*`, `r3.rx_only_exfil.client.*`,
`r4.portscan.*`, `r4.f27_evidence`, `r5.*`, `r6.*`, `r7.*`.

### 8.2 R1 flow-level vs packet-level FPR (explicit honesty block)

The R1 receipt records **two different denominators**, and neither is a
flow-level FPR:

- packet-level benign block rate: `r1.benign_hard_negative_budget.packet_block_rate`
  = **0.219178** (16 blocked / 73 packets seen, `packets_blocked=16`,
  `packets_seen=73`; also `r1.verdict_block_delta=16`,
  `r1.pkts_seen_delta=73`).
- request-level benign failure rate: `r1.benign_hard_negative_budget.request_failure_rate`
  = **0.1538** (2 failed / 13 requests; `requests=13`, `requests_ok=11`,
  `requests_failed=2`, `request_failure_budget=2`; keepalive_requests=12).
- model/row target: `r1.benign_hard_negative_budget.model_target_row_fpr`
  = **0.015** (1.5% row target; the same block carries the note "a request
  fails if any of its packets alarms; the 1.5% row target compounds per
  request").
- flow counters exist but do not yield a flow-level FPR: `r1.flows_created_delta=26`,
  `r1.cache_hits_delta=14`; the receipt has no per-flow blocked count.
- Phase 4B-3 Before values: packet block rate 0.075949, request failure
  rate 0.0769 (`phase4b3/live-redteam-metrics.json`
  `r1.benign_hard_negative_budget.*`).

Paper rule: if the manuscript writes "R1 flow-level FPR", that number does
**not** exist in the receipts (Not-done-or-Blocked). Report packet-level
0.219178 and request-level 0.1538 separately with their denominators, and
never relabel either as flow-level FPR.

### 8.3 Live T4 in Phase 4C (single run; superseded by §9 5+5)

R2 `t4` (the single 4C run; Before R8 has no `t4` key):

- generator: 260 rows attempted, 1024 B payload, ping every 16 rows
  (`t4.bidir_exfil.client.payload_bytes`, `.rows_attempted`,
  `.ping_every_rows`; `t4.rx_only_exfil.client.*`).
- bidir: `bytes_before_block_or_completion` 16534, rows 16, outcome
  `stopped_at_ping` (`TimeoutError: timed out`), pings 1 sent/0 ok/1 failed,
  elapsed 2.007 s, pkts 17/17, block 14/pass 3, stages periodic 0/t05 1/t1 1/t2g 1/t2m 0,
  egress pkts/bytes/drop 2/0/0, cache 13, flows 1.
- rx_only: bytes 268990, rows 260, outcome `completed`, pings 17/17/0,
  elapsed 0.022 s, pkts 280/280, block 0/pass 280, periodic 8/t05 1/t1 9/t2g 9/t2m 0,
  egress 0/0/0, cache 0, flows 1.
- measured comparison: `t4.measured_bidir_vs_rx_only.measured_bytes_difference_rx_minus_bidir`
  = 252456; `periodic_crossing_observed` bidir false / rx_only true.

This single-run T4 asymmetry is **not** the Phase 5A 5+5 result (next
section); label it as the Phase 4C single run if cited at all. Phase 4B-3
contains no T4 scenario or `t4` key (Before T4 absent).

---

## 9. §6 Evaluation — RQ4/Phase 5A: latency 10-trial and T4 5+5 per-trial result

### 9.1 Latency 10-trial (R10; R11)

`docs/receipts/v2/phase5/latency-10trial-stats.json`
(`generated_utc 2026-12-26T00:03:53Z`; `command
"/usr/bin/python3 scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness"`;
checks: n_trials_requested 10, n_trials_rc0 10, n_harness_pass 10,
all_trials_ok true, all_paths_complete true, repeat 100000, n_paths 7,
ok true). Values = `stats.<path>.<min|p25|median|mean|p75|p95|iqr|max>` in
ns/pkt, n=10:

| path | min | p25 | median | mean | p75 | p95 | iqr | max |
|---|---|---|---|---|---|---|---|---|
| entry_cached_drop | 43 | 44.25 | 45 | 45 | 45.75 | 46.55 | 1.5 | 47 |
| entry_cached_pass(amortized) | 52 | 53 | 53.5 | 58.1 | 58.25 | 74.75 | 5.25 | 77 |
| tier05 | 40 | 42.25 | 44.5 | 50.4 | 59.5 | 67.3 | 17.25 | 70 |
| tier1_clear_benign | 24 | 25 | 26 | 26.4 | 27 | 29.65 | 2 | 31 |
| tier1_to_t2_gbdt_mtd | 163 | 195.25 | 202.5 | 222.3 | 254 | 300 | 58.75 | 327 |
| tier1_to_t2_tinymlp | 1027 | 1155 | 1206 | 1239.2 | 1263 | 1509.45 | 108 | 1698 |
| tc_egress | 26 | 27 | 29 | 28.6 | 29.75 | 31 | 2.75 | 31 |

Receipt text R11 repeats the same seven `STATS <path>` lines and ends
`PHASE5A_LATENCY_10TRIAL: PASS`. Honesty (R10 `environment.honesty` and
`method.honesty`): BPF_PROG_TEST_RUN kernel durations on generic XDP/TC
path under WSL2, reported as ns/pkt with `--bench-repeat 100000`; NOT
native-XDP hardware, line-rate, or Mpps (Rule 9).

### 9.2 T4 5+5 trial — per-trial result (R12; R13)

`docs/receipts/v2/phase5/t4-5trial-stats.json`
(`generated_utc 2026-12-26T00:20:25Z`; schema
`orthoguard-v2-phase5a-t4-5trial/1`; command
`/usr/bin/python3 scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness --skip-latency`).
Checks: n_trials_requested 10, n_trials_ok 10, n_bidir_trials_ok 5,
n_rx_only_trials_ok 5, n_bidir_summaries 5, n_rx_only_summaries 5,
all_teardowns_clean true, all_scenarios_ok true, all_trials_ok true,
all_metric_stats_complete true, all_teardowns_recorded true,
all_work_dirs_removed true, n_pairs 5, all_pairs_complete true, ok true.
Every trial: fresh testbed, `teardown_clean=true`, `ok=true`,
`scenario_ok=true`, `work_dir_removed=true`; all 10 teardown blocks clean
with empty netns/bpffs/detach/teardown error lists.

Trial-level results (`trials[0..9]`, `trials[i].summary`):

| trial | pair | mode | outcome | rows_sent | bytes_sent | block | periodic | egress pkts/bytes/drop | elapsed_s | pings sent/ok/failed |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 1 | bidir | completed | 260 | 268990 | 0 | 7 | 149/131/0 | 0.012 | 17/17/0 |
| 2 | 1 | rx_only | completed | 260 | 268990 | 0 | 8 | 0/0/0 | 0.015 | 17/17/0 |
| 3 | 2 | bidir | completed | 260 | 268990 | 0 | 8 | 158/131/0 | 0.01 | 17/17/0 |
| 4 | 2 | rx_only | completed | 260 | 268990 | 0 | 8 | 0/0/0 | 0.025 | 17/17/0 |
| 5 | 3 | bidir | stopped_at_ping | 16 | 16534 | 14 | 0 | 2/0/0 | 2.006 | 1/0/1 |
| 6 | 3 | rx_only | completed | 260 | 268990 | 0 | 8 | 0/0/0 | 0.007 | 17/17/0 |
| 7 | 4 | bidir | completed | 260 | 268990 | 0 | 10 | 149/131/0 | 0.007 | 17/17/0 |
| 8 | 4 | rx_only | completed | 260 | 268990 | 0 | 8 | 0/0/0 | 0.007 | 17/17/0 |
| 9 | 5 | bidir | completed | 260 | 268990 | 0 | 7 | 100/131/0 | 0.017 | 17/17/0 |
| 10 | 5 | rx_only | completed | 260 | 268990 | 0 | 8 | 0/0/0 | 0.011 | 17/17/0 |

Trial 5 detail: `stop_at "ping"`, `stop_reason "TimeoutError: timed out"`;
rows 16/260, bytes 16,534/268,990, pings 1 sent / 0 ok / 1 failed,
pkts_seen 22 / parsed 17, verdict block 14 / pass 8, stage_tier05 1,
stage_tier1 1, stage_tier2_gbdt 1, stage_tier2_mlp 0, stage_periodic 0,
egress pkts 2 / bytes 0 / drop 0, cache_hits 13, flows_created 1,
tailcall_fail 0. All other trials: stage_tier05 1, stage_tier2_mlp 0,
egress_drop 0, tailcall_fail 0, flows_created 1; trial 8 records
`pkts_seen_delta=282`, `verdict_pass_delta=282` (parsed 281) and trial 9
records 277/277 (parsed 276) vs 283/283 (parsed 282) in the other
completed trials; trial 5 `cache_hits_delta=13` is the only non-zero cache
value.

Per-mode statistics (5 trials each; median [min..max], mean where useful):

| metric | bidir | rx_only | key |
|---|---|---|---|
| rows_attempted | 260 [260..260] | 260 [260..260] | `stats.<mode>.metrics.rows_attempted` |
| rows_sent | 260 [16..260], mean 211.2 | 260 [260..260] | `.rows_sent` |
| bytes_attempted | 268990 [268990..268990] | 268990 [268990..268990] | `.bytes_attempted` |
| bytes_sent | 268990 [16534..268990], mean 218498.8 | 268990 [268990..268990], mean 268990 | `.bytes_sent` |
| pings_sent / pongs_ok / pings_failed | 17 [1..17] / 17 [0..17] / 0 [0..1] (means 13.8 / 13.6 / 0.2) | 17 / 17 / 0 | `.pings_sent`, `.pongs_ok`, `.pings_failed` |
| verdict_block_delta | 0 [0..14], mean 2.8 | 0 [0..0] | `.verdict_block_delta` |
| verdict_pass_delta | 283 [8..283], mean 226.8 | 283 [282..283], mean 282.8 | `.verdict_pass_delta` |
| egress_drop_delta | 0 [0..0] | 0 [0..0] | `.egress_drop_delta` |
| egress_bytes_delta | 131 [0..131], mean 104.8 | 0 [0..0] | `.egress_bytes_delta` |
| egress_pkts_delta | 149 [2..158], IQR 49, mean 111.6 | 0 [0..0] | `.egress_pkts_delta` |
| stage_periodic_delta | 7 [0..10], IQR 1, mean 6.4 | 8 [8..8] | `.stage_periodic_delta` |
| stage_tier05_delta | 1 [1..1] | 1 [1..1] | `.stage_tier05_delta` |
| stage_tier1_delta / stage_tier2_gbdt_delta | 8 [1..11], mean 7.4 / same | 9 [9..9] / 9 [9..9] | `.stage_tier1_delta`, `.stage_tier2_gbdt_delta` |
| stage_tier2_mlp_delta | 0 [0..0] | 0 [0..0] | `.stage_tier2_mlp_delta` |
| tailcall_fail_delta | 0 [0..0] | 0 [0..0] | `.tailcall_fail_delta` |
| flows_created_delta | 1 [1..1] | 1 [1..1] | `.flows_created_delta` |
| cache_hits_delta | 0 [0..13], mean 2.6 | 0 [0..0] | `.cache_hits_delta` |
| pkts_seen_delta / pkts_parsed_delta | 283 [22..283] / 282 [17..282] | 283 [282..283] / 282 [281..282] | `.pkts_seen_delta`, `.pkts_parsed_delta` |
| elapsed_s | 0.012 [0.007..2.006], mean 0.4104 | 0.011 [0.007..0.025], mean 0.013 | `.elapsed_s` |
| outcome_counts | {"completed":4,"stopped_at_ping":1}, completed_count 4, periodic_crossing_count 4 | {"completed":5}, completed_count 5, periodic_crossing_count 5 | `stats.<mode>.outcome_counts`, `.completed_count`, `.periodic_crossing_count` |

Paired difference (`stats.measured_difference`): pair 1 (bidir trial 1 /
rx-only trial 2) 268990 vs 268990 → diff 0; pair 2 (3/4) 268990 vs 268990
→ 0; **pair 3 (5/6) 16534 vs 268990 → 252456**; pair 4 (7/8) 268990 vs
268990 → 0; pair 5 (9/10) 268990 vs 268990 → 0
(`stats.measured_difference.pairs[0..4]`). `bytes_rx_minus_bidir`
statistics: n=5, min 0, p25 0, median 0, mean 50491.2, p75 0, p95 201964.8,
IQR 0, max 252456 (`stats.measured_difference.bytes_rx_minus_bidir.*`).

**Honest result (mixed per-trial, not a clean all-pairs null):** 4 of 5
bidir trials completed the full 268,990 B / 260 rows with 0 blocked packets,
0 `egress_drop` and `stage_periodic` 7–10; bidir trial 5 (pair 3) stopped
at ping after 16 rows / 16,534 B with 14 blocked packets, 0 periodic and a
2.006 s timeout. All 5 RX-only trials completed the full 268,990 B / 260
rows with 0 blocked packets, 0 `egress_drop` and `stage_periodic` 8 every
trial. The paired RX-minus-bidir byte difference is therefore 0 in 4 of 5
pairs and 252,456 in pair 3, driven solely by bidir trial 5 (median 0,
mean 50,491.2, max 252,456); egress packet deltas vary 2–158 in bidir vs
0 in RX-only, with egress bytes 131 (or 0 in trial 5) vs 0. With n=5 per
mode and one stalled bidir trial, report this as observed trial-level
variance and do not claim a defense benefit, a bidir loss, or mode
superiority. This supersedes the Phase 4C single-run `stopped_at_ping` T4
observation (a different single run; not a Before/After pair and not to be
aggregated with this 5+5 run). Receipt R13 repeats all `TRIAL 1..10`,
`PAIR 1..5` and `STATS` lines and ends `PHASE5A_T4_5TRIAL: PASS`.

---

## 10. Figures 1–6 (captions + artifacts; receipt R14)

Build: `python3 scripts/v2_phase5_make_figures.py`,
`docs/receipts/v2/phase5/figures-build-receipt.txt`
(`date_utc 2026-12-26T00:27:41Z`, `rc=0`, 12 files, no extras; figures
rebuilt at dpi=300).
Every plotted value is read at runtime from the named receipt (static test
R15 `test_phase5_figure_script_has_no_hardcoded_metrics` PASS, and
`test_phase5_fig3_rejects_non_monotone_and_inconsistent_iqr` PASS). Captions
below are the receipt-backed captions for the manuscript.

### Fig. 1 — `docs/receipts/v2/phase5/figures/fig1_cascade_fpr_curves.{pdf,png}`
(PDF 28,999 B, PNG 246,021 B; source `phase4c/phase2-errata-rescore.json`)

> **Caption.** Cascade operating curve and per-CIA-family recall (offline
> frozen-model Phase 4C rescore). Left: strict-Tier-2 cascade recall at
> calibration target benign FPR 0.5%, 1.0%, 1.5%, 2.0% (tau_05=2384,
> tau_05_cal_fpr 0.002963) for `og_v2_gbdt_mtd`, `og_v2_nomtd`,
> `tiny_mlp_int8` (recall 0.574871–0.593955). Right: headline cascade
> per-CIA-family recall A=0.879948 (n=65,805), C=0.454760 (n=69,872),
> I=0.605439 (n=38,757). Source:
> `docs/receipts/v2/phase4c/phase2-errata-rescore.json`
> (`table4_flow_cascade_and_operating_curve`). Offline frozen-model
> rescore; no live measurement.

### Fig. 2 — `docs/receipts/v2/phase5/figures/fig2_eot_adversarial_robustness.{pdf,png}`
(PDF 29,548 B, PNG 332,691 B; source `phase4c/phase2-errata-rescore.json`)

> **Caption.** White-box EoT salt-aware attacker at budgets B2
> (`eps_frac 0.15`, `chaff_max 2`) and B4 (`eps_frac 0.35`,
> `chaff_max 6`): ROC-AUC, detection rate at calibrated threshold, and FPR
> at calibrated threshold for clean vs adaptive probes across OG-Bidir
> GBDT-MTD (salt-known and salt-unaware split), OG-NoMTD, TinyMLP int8,
> static GBDT, vanilla, and advtrain. Sample n=1,200 (600 attack / 600
> benign; 200 attack per family); statistic min-of-5; threshold calibrated
> at 1.5% benign FPR. Source:
> `docs/receipts/v2/phase4c/phase2-errata-rescore.json`
> (`table7_eot_salt_aware`). Offline frozen-model evaluation; no live
> claim.

### Fig. 3 — `docs/receipts/v2/phase5/figures/fig3_kernel_latency_and_verifier.{pdf,png}`
(PDF 33,281 B, PNG 305,744 B; sources `phase5/latency-10trial-stats.json`,
`phase4c/bpf-build-verifier-harness-receipt.txt`)

> **Caption.** Kernel-path latency distribution (10 independent trials,
> 7 paths, `--bench-repeat 100000`; median, IQR bar, min–max whisker, p95;
> ns/pkt harness-reported) and verifier processed-instruction counts for
> the six programs at load (entry 37,729; Tier-0.5 1,925; Tier-1 483;
> Tier-2 GBDT 4,614; Tier-2 MLP 32,361; TC egress 487). Sources:
> `docs/receipts/v2/phase5/latency-10trial-stats.json`;
> `docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt`.
> Honesty: BPF_PROG_TEST_RUN generic XDP/TC path under WSL2; not
> native-XDP, line-rate, or Mpps.

### Fig. 4 — `docs/receipts/v2/phase5/figures/fig4_lodo_and_modern_scorecard.{pdf,png}`
(PDF 35,003 B, PNG 638,597 B; sources `phase4a2/phase2-full-run-eval.json`,
`phase4c/phase2-errata-rescore.json`, `phase4c/c-parity-receipt.txt`)

> **Caption.** 6-fold public LODO (`pillar2_public_lodo`: macro teacher
> recall at operating point 0.455431, macro teacher ROC-AUC 0.821125,
> macro Tier-0.5 ROC-AUC 0.586486, macro teacher PR-AUC 0.98015; per-fold
> recall and ROC-AUC for ctu13_full, iot23_stratosphere,
> kaggle_attack_scenarios, kaggle_dos_pcaps, kaggle_kitsune,
> kaggle_tii_ssrc_23), 22-scenario modern holdout scorecard (tau_05
> −2965, tau_2 558), and C vs Python parity (10 models × 20,000 rows;
> TOTAL comparisons 200,000, mismatches 0, `C_PARITY: PASS`). Sources:
> `docs/receipts/v2/phase4a2/phase2-full-run-eval.json`;
> `docs/receipts/v2/phase4c/phase2-errata-rescore.json`;
> `docs/receipts/v2/phase4c/c-parity-receipt.txt`. Offline
> frozen-model/fixture measurements.

### Fig. 5 — `docs/receipts/v2/phase5/figures/fig5_live_redteam_summary.{pdf,png}`
(PDF 32,145 B, PNG 452,825 B; source `phase4c/live-redteam-metrics.json`)

> **Caption.** Phase 4C live red-team/plumbing suite R1–R6 (WSL2 NetNS
> veth, generic-XDP ingress + clsact-TC egress): per-arm packet block rate,
> stage deltas (Tier-0.5, Tier-1, Tier-2 GBDT, Tier-2 MLP, periodic), R3
> DNS-tunnel-vs-CDN and R5 static-vs-rotated block rates, and R6 zero-reload
> engine-swap Tier-2 routing (GBDT window 1 = 3, window 2 = 2, MLP window =
> 2). R1 benign request budget annotated. Shipped thresholds
> tau_05=−2965, tau_2=558, tau_2_mlp=599. Source:
> `docs/receipts/v2/phase4c/live-redteam-metrics.json`. Functional
> stage/egress counters only; not a detection-quality, Mpps or latency
> measurement.

### Fig. 6 — `docs/receipts/v2/phase5/figures/fig6_rule3_t4_5trial_ablation.{pdf,png}`
(PDF 30,804 B, PNG 432,596 B; source `phase5/t4-5trial-stats.json`)

> **Caption.** T4 sustained exfiltration, 5 trials per mode (5 bidir +
> 5 RX-only; 260 rows × 1,024 B payload, ping every 16 rows; generator
> `exfil_sustained`): per-pair bytes sent and rows sent (bidir 4/5 trials
> completed 268,990 B / 260 rows; bidir trial 5 stopped_at_ping at 16 rows /
> 16,534 B with 14 blocked packets and 0 periodic; RX-only 5/5 completed
> 268,990 B / 260 rows with 0 blocked packets), ping/pong outcomes
> (medians 17 sent / 17 ok / 0 failed per mode; bidir ranges 1–17 / 0–17 /
> 0–1), and counters (median [min–max]: verdict-block bidir 0 [0–14] vs
> RX-only 0 [0–0]; `stage_periodic` bidir 7 [0–10] vs RX-only 8 [8–8];
> `egress_pkts` bidir 149 [2–158] vs RX-only 0 [0–0]; `egress_drop` 0 in
> all 10 trials; `stage_tier05` 1 in all trials). Paired RX-only minus bidir
> byte difference = 0 in 4 of 5 pairs and 252,456 B in pair 3 (median 0,
> mean 50,491.2, max 252,456; `stats.measured_difference`), driven by
> bidir trial 5. Per-trial functional observation only; no bidir/RX-only
> benefit or defense-performance claim. Source:
> `docs/receipts/v2/phase5/t4-5trial-stats.json`. WSL2 NetNS veth
> generic-XDP + clsact TC; functional plumbing only, no native-XDP/Mpps
> claim.

Figure provenance (R14): exactly 6 stems × PDF+PNG = 12 files under
`docs/receipts/v2/phase5/figures/`; no other files. R15
`test_phase5_figures_exist_nonempty_300dpi` PASS (all PNGs ≥600×400 and
pHYs ≈300 dpi; PDFs `%PDF-` with `%%EOF`).

---

## 11. Verifier / harness / C-parity / non-regression summary (for §4 and appendix)

- Verifier: 6 programs `37729, 1925, 483, 4614, 32361, 487` processed
  instructions (limit 1,000,000); `program[0..5]` summary equals load-log
  lines (R3). Harness 5,264 checks, 0 failures, `HARNESS: PASS`,
  `harness_rc=0` (R3).
- C parity: 10 models × 20,000 rows, 0 mismatches, 200,000 comparisons,
  `C_PARITY: PASS` (R4; embedded R1
  `frozen_model_load.c_parity.models.*.mismatches=0`).
- Non-regression: R5 (Phase 4C) all suites rc=0 (9/19/33/7+1skip/4/2/2),
  ABI hashes `47c3eec2...df93390c` PASS, `FEATURE_NAMES=30`,
  `ABI_V2_CHECK: PASS`, cross-layer audit 10/10 PASS, post-QA re-verify
  2 passed; R15 (Phase 5A, `2026-12-26T00:39:51Z`) pytest 15 passed in
  1.42s (rc=0) / plain 15 passed, 0 skipped, 0 failed (rc=0), ABI hash check
  PASS, ABI_V2_CHECK PASS, cross-layer audit 10/10 PASS, git diff vs
  `fac2969` empty, frozen surface untouched (R15 lines 4–82).
- Cleanup: R6 (4C) and R16 (Phase 5A) no `og_v2` netns, no bpffs
  `og_v2` entries, no leftover phase5a T4 / netns work dirs; R12
  `checks.all_work_dirs_removed=true`.
- Figures: R14 `python3 scripts/v2_phase5_make_figures.py` rc=0, 12 files
  (6 stems × PDF+PNG) rebuilt at dpi=300 (R15 dpi test PASS).
- Frozen model identity: R1 `frozen_model_load.source "OGM2 .bin weights
  only (never retrained)"`; weights round-trip byte-exact for gbdt/mlp;
  10-model specs sidecar sha256 `9a454bcc...` is recorded in
  `phase4b3/recalibration.json` (not re-measured in 4C; see Unverified).

---

## 12. Honesty Lists (binding; every number above is receipt-backable)

### Verified (backed by the named receipt fields above)

- Rescore R1: corpus 1,021,190; splits 706,659/102,310/205,608; headline
  cascade flows 200,051 / recall 0.648641 / F1 0.784707 / FPR 0.031073 /
  PR-AUC 0.996316 / short-flow recall 0.625780 / short-flow FPR 0.029350 /
  clean-non-MAWI FPR 0.103628; per-family 0.879948/0.454760/0.605439;
  operating-curve table (tau_05 2384, tau_05_cal_fpr 0.002963 across all
  4 targets; strict_tier2 true); Table 6 22 scenarios and values listed;
  Table 7 B2/B4 values listed; `frozen_model_load.c_parity` all 0
  mismatches; tier1 views (3 leaves after, 1 demoted, 16 collision rows, 0
  modern collision rows, offload_benign 0.2479, attack_escape 0.0).
- R7 full-run: identity rows/splits; gates 5/6 with gate2 FAIL recall
  0.61089/F1 0.758183/short-flow 0.584688; gate values listed; LODO 6
  folds, macro values 0.455431/0.821125/0.586486/0.98015; Pillar values
  listed; 10-model bundle 28,764 B; teacher backends.
- R2 live 4C: all R1–R7 and T4 values listed in §8–§9; shipped thresholds
  -2965/558/599; leaf-class vector length 64, CLEAR_ATTACK [23,29,39],
  CLEAR_BENIGN [17], 60 ESCALATE; R2 flood/flood profile; R3 Rule-3
  ablation and DNS 1.0 vs 0.0; R4–R7 values; T4 single-run values.
- R8 Before live 4B3: all Before values listed; no `t4` key.
- R9 Before rescore 4B3: numerically identical to R1 except
  `command`/`generated_utc`/`run.wall_s`/`environment.rss_mb`.
- R10/R11 latency: 10 trials, 7 paths, all stats listed, checks all true,
  PASS line; honesty string.
- R12/R13 T4 5+5: 10/10 trials ok, all teardowns clean,
  all_work_dirs_removed true; bidir 4/5 completed 268,990 B / 260 rows
  (0 block, 0 egress_drop) and trial 5 stopped_at_ping at 16 rows /
  16,534 B (14 block, 0 periodic, pings 1/0/1, 2.006 s, egress 2 pkts/0 B);
  rx_only 5/5 completed 268,990 B / 260 rows (0 block, 0 egress_drop,
  periodic 8 each); paired difference 0 in 4 pairs and 252,456 in pair 3
  (median 0, mean 50,491.2, max 252,456); egress pkts bidir
  149,158,2,149,100 / bytes 131,131,0,131,131 / drop 0 all 10 trials;
  periodic bidir 7,8,0,10,7 vs rx 8×5; tailcall_fail 0 all 10; PASS line.
- R3 verifier/harness: 6 programs counts 37729/1925/483/4614/32361/487,
  5,264 checks 0 failures, HARNESS PASS, drops/periodic counters listed.
- R4 C parity 200,000 comparisons/0 mismatches/PASS.
- R5/R15 non-regression, ABI, cross-layer audit 10/10, frozen surface; R15
  (`2026-12-26T00:39:51Z`) pytest 15 passed in 1.42s / plain 15 passed,
  0 skipped, 0 failed; R6/R16 cleanup; R14 12 figure files + sizes + rc=0;
  R1 tier1 views (`clear_attack_benign_fpr` 0.0, cohort keys 12149/117/
  12266/304, collision rows 16/0, leaves 4→3).

### Unverified-or-Mock

- **Offline frozen-model evidence (Figs 1, 2, 4; Tables 4/6/7; R1/R7/R9)**
  is not live: it is a rescore / bakeoff on the capped local corpus
  (1,021,190 rows, not the entire raw corpus); no live traffic claim.
- **WSL2 generic path only (R2/R8/R10/R12/R13/R3)**: all live and bench
  numbers are Linux NetNS veth generic-XDP ingress + clsact TC egress or
  `bpf_prog_test_run` on the generic path; no native-XDP, line-rate, or
  Mpps claim (Rules 7 and 9).
- **EoT is a sampled white-box stress** (min-of-5; R1 sample n=1200; R7
  sample n=3000 with a different salt histogram); not exhaustive.
- **R1 flow-level FPR does not exist**; packet-level 0.219178 and
  request-level 0.1538 are different denominators (§8.2).
- **Unreadable/null fields**: f28/f29 flow dumps are `null` (ctl has no
  dump-flows); `og_src_rate_map` not pinned so R4 f27 fanout is not read
  directly (`r4.f27_evidence`); 4B-3 `tc_action_dropped` null replaced by
  4C `egress_drop`, but R3/R4/T4 4C bidir still record 0 egress bytes with
  non-zero egress packet deltas (R3 bidir 2 pkts, R4 164 pkts, T4 4C bidir
  2 pkts; T4 5+5 trial 5 bidir 2 pkts/0 B); R1 egress 15 pkts/78 B; R2
  9110 pkts/20 B. Report as recorded, do not normalize.
- **R2 4C stage-summary attribution gap**: `stage_summary.stage_tier05`
  8410 vs non-zero component rows raw-SYN 8383 + slowloris 26 = 8409;
  t1/t2g 107 = 82+25 and block 8109 = 8099+10 agree; no explanation in
  receipt, no number adjusted.
- **Run-to-run variance / earlier logs**: R2's earlier
  `live-redteam-run3-prefix-tc-fix.log` (retained) differs from the final
  4C receipt (e.g. T4 bidir run3 completed 260/268990 while final stopped
  at 16/16534; R1/R2/R3/R4/R5/R6 small counter differences; see
  `phase4c-summary.md` §Honesty List). The final receipt is the reported
  one; variance is disclosed. Phase 5A trial stats show egress packet
  variance 2–158 bidir across trials (RX-only 0) and one bidir trial
  (pair 3, trial 5) stopping at ping at 16 rows / 16,534 B with 14 blocks,
  while the other 4 bidir and all 5 RX-only trials completed 268,990 B /
  260 rows with 0 blocks.
- **R12/R13 T4 5+5 single-trial stall (pair 3, bidir trial 5)**: the
  receipt records `stopped_at_ping`, `TimeoutError: timed out` at ping 1
  after 16 rows / 16,534 B, 14 blocked packets, 0 periodic, 2 egress pkts /
  0 B, 2.006 s, cache_hits 13; no cause is recorded. n=5 per mode; the
  paired mean 50,491.2 is driven by this one trial (median 0, 4 pairs 0).
  Do not attribute it to bidir mode, claim a defense benefit/loss, or
  generalize.
- **Specs sidecar hashes / recalibration details** (e.g. `9a454bcc...`,
  weights byte-exact) are in `phase4b3/recalibration.json` and
  `phase4b3-summary.md`, not re-measured by 4C; 4C records
  `specs_reattach.abi_sha256` and `frozen_model_load` values only.
- **Phase 4B-3 summary text vs receipt fields**: the summary's Table 4
  paragraph quotes recall 0.648641; its §2 gate row quotes recall
  0.648641 and §5 quotes earlier all-stage numbers; always cite the JSON
  keys listed here, not prose.
- **`pillar6_eot_and_parity` R7 vs `table7` R1** are different sample
  draws; do not combine.
- **Figure captions** are drafted in this manifest from script/receipt
  content; no LaTeX manuscript exists yet on disk to compile them, and no
  visual inspection of rendered PDFs was performed in this task (files
  validated only by headers/sizes/PNG dpi test R15).
- **`docs/receipts/phase7*` and `paper/*.tex` (pre-existing untracked
  legacy files)** belong to the previous wave/paper and were not used as
  sources for any v2-next number here.

### Not-done-or-Blocked

- **No native-XDP / bare-metal / line-rate / Mpps measurement** exists in
  this receipt set; hardware receipt required (Rule 9).
- **No v2-next manuscript/LaTeX exists on disk**; sections in this manifest
  are planned slots. Typesetting/citation is not done here.
- **No flow-level FPR for R1** (blocked: receipt has no per-flow blocked
  count); only packet-level 0.219178 and request-level 0.1538.
- **No Before T4 in Phase 4B-3** (`t4` key absent); the 4C single-run T4
  is not a Before/After pair; Phase 5A 5+5 is a separate per-trial run
  (mixed: 4/5 bidir completed, trial 5 stopped at ping; 5/5 RX-only).
- **No T4 defense/performance conclusion**: paired `rx_minus_bidir` is 0 in
  4 pairs and 252,456 B in pair 3 (bidir trial 5 stopped at ping after 16
  rows / 16,534 B; RX-only trial 6 completed 268,990 B); n=5 per mode with
  a single stalled bidir trial — do not claim bidir loss/benefit, RX-only
  superiority, or a defense effect from this run.
- **No label-noise η sweep / poisoning sweep / RQ3 continual-adaptation
  receipts** are present in this v2-next evidence set (not in phase4c /
  phase4a2 / phase4b3 / phase5); if the paper's RQ3 needs those, they are
  blocked pending new receipts.
- **No full Rule-3 unidirectional-vs-bidirectional benchmark** beyond the
  R3 ablation and T4 5+5 (both recorded modes); do not generalize.
- **No LRU eviction / ringbuf-starvation / tail-call-overhead standalone
  cost sweep** in these receipts (R2 flood, R4, R5, R6, R7 provide
  functional counters only).
- **No git commit** by this worker; no build/bench/test/NetNS/XDP command
  was run for this manifest (read-only receipt inspection, file hash/size
  listing and JSON receipt parsing only).

---

## 13. Anti-Paperware Standing Rules 1–9 — evidence check for this manifest

| Rule | Requirement | Where satisfied / gap (cite) |
|---|---|---|
| 1 No hype terminology | no "AI orchestrates AI"; precise systems/ML terms | This manifest uses *Cascaded Cost-Aware Mixture-of-Experts / Tier-1 inline filter / Tier-2 experts* terms; no prohibited phrase appears. |
| 2 Quantified two-tier trade-off | Tier-1 inline depth≤4, no tail call, 80–90% clear; Tier-2 tail-call/percpu experts cost & FPR measured | Receipt-backed Tier-1 offload: 0.2479 on the exported training-time views/spec carried by R7 `quality_gates.gates.gate1_tier1.offload_rate` (PASS; `attack_escape_rate` 0.0; same 0.2479 in R1 `frozen_model_load.recalibrated_not_retrained.tier1_views.offload_benign`), vs R1 Table 6 holdout all-stage `tier1_holdout_metrics.offload_benign` 0.001621 with `gate1_criteria_on_test_split.offload_gt_0.15=false`, and R1 `gate1_eligible_stage34.offload_benign` 0.166667 with `gate1_criteria.offload_gt_0.15=true` (Gate 1 evaluated on the stage-3/4 eligible cohort, not the all-stage benign share). Tier-2 table/curve in R1; latency by path in R10 (tier1_clear_benign 26 ns vs tier1_to_t2_gbdt_mtd 202.5 vs tier1_to_t2_tinymlp 1206 ns medians). Gap/exception: shipped tree depth 5 (`OG_V2_T1_MAX_DEPTH 5`, operator-authorized in `phase4a2-summary.md`), not depth≤4; the 80–90% clear-traffic target is not met by the recorded holdout offload (R7 carried spec 0.2479; R1 holdout all-stage 0.001621, eligible stage-3/4 0.166667) — report honestly. |
| 3 XDP ingress physics honesty | XDP sees ingress; primary bump-in-the-wire; benchmark bidirectional vs unidirectional and say which | R3 live Rule-3 ablation records bidir vs `--no-tc-egress` RX-only counters (bidir 61 pkts block 34 / rx-only 69 pkts block 0; egress only fed by TC companion); T4 5+5 records both modes (bidir 4/5 completed 268,990 B, trial 5 stopped_at_ping 16,534 B / 14 blocks; RX-only 5/5 completed 268,990 B / 0 blocks; paired diff 0 in 4 pairs, 252,456 in pair 3; §9.2). Both are WSL2 generic XDP+TC; no native claim. No pure unidirectional end-host benchmark beyond these ablations (Not-done). |
| 4 No magical DPI / 100% oracle | no TLS payload assumption; labels from victim telemetry + confidence gating + golden canary; noise η∈{0..20%} and 10-wave sweeps measured | No payload/DPI claim in this manifest; offline tables use label-only flows; label-noise/poison sweeps are NOT in these receipts (Not-done; must not claim in v2-next paper from this set). R1/R7 record denominator/cohort composition (tier1_holdout_metrics, 22 scenarios) rather than oracle accuracy. |
| 5 No security-theater MTD | flow-sticky assignment, orthogonal subspaces, EoT adaptive attacker ASR vs real impact | Table 7 EoT salt-aware with salt-known/salt-unaware (B2/B4), per-flow salt splitmix64 %3 histogram, min-of-5; mapping is offline frozen-model stress (no live EoT claim). Live R2 and R6 stage counters show routing; no live EoT ASR claim. |
| 6 Data-plane self-defense | LRU eviction, ringbuf starvation, tail-call overhead each benchmarked | R2 9000-SYN flood + slowloris + random dports: blocks 8109, flows 9030, cache 540; R4 portscan; R5 rotation; R6 swap; R7 clean; tailcall_fail_delta 0 everywhere; R1 egress_drop 0; R2 egress_drop 65; R5 egress_drop 16. Gaps: no standalone LRU-eviction or ringbuf/CPU-starvation cost line in this receipt set (Not-done). |
| 7 Honest hot-swap claims | no "0% packet loss"; "zero lock-induced drops"; report drop rate under load | R6 2 engine swaps, 0 reloads, slots 2→3→2, stage routing deltas recorded; R5 egress_drop 16, R2 65, T4 5+5 0 in all 10 trials; no zero-loss wording; T4 5+5 egress_drop 0 in all 10 trials is a functional measurement, not a loss guarantee. |
| 8 Live functional problem-space | live socket/application attack agents vs real victim; offline PCAP labeled unverified for problem space | Live R2 R1–R7 and R12/R13 T4 use real NetNS/veth live client generators (slowloris/raw SYN/random dport/perturb/portscan/exfil) and clean teardown; all offline R1/R7/R9 evidence is labeled offline frozen-model, not live problem-space proof. T4 generator is `exfil_sustained` live client. |
| 9 Honest performance claims | no line-rate from veth; per-packet CPU cycles/ns via `bpf_prog_test_run`+perf stat; state environment; Mpps only native hardware | R10/R11 latency is ns/pkt from `bpf_prog_test_run` on generic XDP/TC path under WSL2, 10 trials with IQR; honesty strings in R10/R12/R2; R3 note; no Mpps/line-rate claim anywhere. Native-XDP hardware receipt is Not-done/Blocked. |

---

## 14. Integrity and scope statement

- Compiled exclusively from the receipts in §0; **no new measurement was
  run** (no make/clang/build, rescore, benchmark, pytest, NetNS/XDP or git
  commit). Reading JSON/text receipts, listing files, and computing file
  sha256/sizes were read-only.
- File inventory verified: all receipt paths, figure files (12) and
  referenced scripts exist on disk at compile time; figure file sizes
  match R14 (FIG1 28999/246021 B, FIG2 29548/332691 B, FIG3 33281/305744 B,
  FIG4 35003/638597 B, FIG5 32145/452825 B, FIG6 30804/432596 B). Receipt
  sha256 prefixes in §0 were recomputed from current on-disk bytes
  (R15 `e0a8224ea7270ebc` after the `2026-12-26T00:39:51Z` non-regression
  regeneration; R14 `1f29891dadf86ef4` matches the `2026-12-26T00:27:41Z`
  figures rebuild; R12/R13/R16 match unchanged bytes; R1–R11 unchanged).
- Edit scope: this file only (`docs/receipts/v2/phase5/paper-numbers-manifest.md`).
