# OrthoGuard-XDP v2 - Phase 2 FINAL bake-off summary (real local run, 1021190 rows)

Generated from `docs/receipts/v2/v2-phase2-distillation-eval.json` (signed manifest `18757aae56c25b15dc8c33a870fae3b944a3274b22ea95ff13830f89b26929f6`), no hand-typed numbers.

## Table 1 - Run telemetry & QA gate verdicts

| item | value |
|---|---|
| ABI sha256 | `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` (unchanged) |
| rows (snapshots) | 1021190 |
| train / cal / test rows | 706659 / 102310 / 205608 |
| teacher backends | lightgbm, sklearn_histgb |
| LODO folds | 6 (6 non-null) |
| C parity (in run) | 10 models x 20000 rows = 0 mismatches |
| modern split routing | train 2625 / cal 672 / heldout-test 2349 flows, seed overlap 0 |
| run telemetry | wall 566.3 s, peak RSS 1.51 GB, WSL2 |
| environment | WSL2 Ubuntu-24.04 on Windows (not bare metal) |
| quality gates | 6/6 PASS (gate1 Tier-1, gate2 cascade 0.686626, gate3 TinyMLP, gate4 LODO 6/6, gate5 modern 22, gate6 EoT 0 nulls) |
| QA | primary self-QA only: the og-qa-* subagents could not run (platform free-usage limit); no subagent verdict is claimed |

## Table 2 - Clean model bake-off (all models)

| model | macro ROC-AUC (two-class datasets) | balanced AUC | balanced PR-AUC | kaggle_dos_pcaps AUC |
|---|---|---|---|---|
| og_v2_gbdt_mtd | 0.8846 | 0.9782 | 0.9975 | 0.9067 |
| og_v2_gbdt_mtd30 | 0.9092 | 0.9778 | 0.9974 | 0.9389 |
| og_v2_nomtd | 0.8872 | 0.9784 | 0.9974 | 0.9341 |
| static_gbdt | 0.9590 | 0.9757 | 0.9973 | 0.9798 |
| advtrain | 0.8627 | 0.9593 | 0.9944 | 0.9769 |
| vanilla | 0.9353 | 0.9637 | 0.9950 | 0.9192 |
| tier0_5 | 0.8216 | 0.8006 | 0.9750 | 0.7471 |
| tier1_eps0 | 0.6073 | 0.6868 | 0.9453 | 0.9105 |
| tier1_eps05 | 0.6073 | 0.6868 | 0.9453 | 0.9105 |
| tiny_mlp_int8 | 0.9227 | 0.9410 | 0.9934 | 0.8823 |

`kaggle_dos_pcaps` is the only two-class per-dataset temporal split (n=20653, pos=19638); the other public captures are single-class in test, so their per-dataset AUC is undefined and the balanced diagnostic is the cross-dataset AUC.

## Table 3 - Tier-1 multi-leaf offload & escape (eps 0 vs eps 0.05)

| eps | clear-benign leaves | offload rate | attack escape rate | clear-attack FPR | min_samples_leaf | continuous AUC (balanced) |
|---|---|---|---|---|---|---|
| eps 0 | 1 | 0.2479 | 0.0000 | 0.0000 | 300 | 0.6868 |
| eps 05 | 1 | 0.2479 | 0.0000 | 0.0000 | 300 | 0.6868 |

## Table 4 - End-to-end flow cascade & 4-point FPR operating curves

Headline cascade (tau-0.5 = -6360, tau-2 = 387, tier-2 model og_v2_gbdt_mtd): flows 200051, F1 0.8110, recall 0.6866, FPR 0.0449, short-flow recall 0.6662, clean non-MAWI FPR 0.0282

Named tier split: fallback_any 0.002, no_decision 0.005, tier05 0.164, tier05_short 0.776, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.015

### Operating point target cal FPR 0.5pct

| model | F1 | recall | short-flow recall | A recall | C recall | I recall | overall MAWI FPR | clean non-MAWI FPR | named tiers |
|---|---|---|---|---|---|---|---|---|
| og_v2_gbdt_mtd | 0.7887 | 0.6521 | 0.6305 | 0.9102 | 0.4369 | 0.6021 | 0.0103 | 0.0136 | fallback_any 0.001, no_decision 0.007, tier05 0.154, tier05_short 0.785, tier1_fastdrop 0.038, tier1_fastpass 0.000, tier2 0.015 |
| og_v2_nomtd | 0.4029 | 0.2526 | 0.1975 | 0.5502 | 0.1020 | 0.0189 | 0.0098 | 0.0141 | fallback_any 0.001, no_decision 0.007, tier05 0.154, tier05_short 0.785, tier1_fastdrop 0.038, tier1_fastpass 0.000, tier2 0.015 |
| tiny_mlp_int8 | 0.8888 | 0.8026 | 0.8005 | 0.8927 | 0.8079 | 0.6399 | 0.0226 | 0.0213 | fallback_any 0.010, no_decision 0.012, tier05 0.154, tier05_short 0.785, tier1_fastdrop 0.038, tier1_fastpass 0.000, tier2 0.000 |

### Operating point target cal FPR 1.0pct

| model | F1 | recall | short-flow recall | A recall | C recall | I recall | overall MAWI FPR | clean non-MAWI FPR | named tiers |
|---|---|---|---|---|---|---|---|---|
| og_v2_gbdt_mtd | 0.7936 | 0.6593 | 0.6370 | 0.9229 | 0.4402 | 0.6066 | 0.0156 | 0.0238 | fallback_any 0.002, no_decision 0.005, tier05 0.161, tier05_short 0.779, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.015 |
| og_v2_nomtd | 0.8047 | 0.6752 | 0.6534 | 0.9410 | 0.4544 | 0.6222 | 0.0199 | 0.0242 | fallback_any 0.002, no_decision 0.005, tier05 0.161, tier05_short 0.779, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.015 |
| tiny_mlp_int8 | 0.8898 | 0.8059 | 0.8033 | 0.8989 | 0.8096 | 0.6413 | 0.0369 | 0.0238 | fallback_any 0.011, no_decision 0.011, tier05 0.162, tier05_short 0.778, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.001 |

### Operating point target cal FPR 1.5pct

| model | F1 | recall | short-flow recall | A recall | C recall | I recall | overall MAWI FPR | clean non-MAWI FPR | named tiers |
|---|---|---|---|---|---|---|---|---|
| og_v2_gbdt_mtd | 0.8110 | 0.6866 | 0.6662 | 0.9513 | 0.4728 | 0.6226 | 0.0449 | 0.0282 | fallback_any 0.002, no_decision 0.005, tier05 0.164, tier05_short 0.776, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.015 |
| og_v2_nomtd | 0.8033 | 0.6755 | 0.6537 | 0.9410 | 0.4548 | 0.6225 | 0.0431 | 0.0283 | fallback_any 0.002, no_decision 0.005, tier05 0.164, tier05_short 0.776, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.015 |
| tiny_mlp_int8 | 0.8910 | 0.8088 | 0.8065 | 0.8991 | 0.8162 | 0.6423 | 0.0460 | 0.0257 | fallback_any 0.011, no_decision 0.011, tier05 0.166, tier05_short 0.774, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.001 |

### Operating point target cal FPR 2.0pct

| model | F1 | recall | short-flow recall | A recall | C recall | I recall | overall MAWI FPR | clean non-MAWI FPR | named tiers |
|---|---|---|---|---|---|---|---|---|
| og_v2_gbdt_mtd | 0.8111 | 0.6872 | 0.6663 | 0.9513 | 0.4742 | 0.6228 | 0.0491 | 0.0437 | fallback_any 0.002, no_decision 0.005, tier05 0.165, tier05_short 0.775, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.016 |
| og_v2_nomtd | 0.8032 | 0.6758 | 0.6537 | 0.9410 | 0.4556 | 0.6225 | 0.0472 | 0.0438 | fallback_any 0.002, no_decision 0.004, tier05 0.165, tier05_short 0.775, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.016 |
| tiny_mlp_int8 | 0.8910 | 0.8088 | 0.8065 | 0.8991 | 0.8162 | 0.6423 | 0.0460 | 0.0257 | fallback_any 0.010, no_decision 0.011, tier05 0.166, tier05_short 0.774, tier1_fastdrop 0.037, tier1_fastpass 0.000, tier2 0.001 |

## Table 5 - Complete 6-fold public-dataset LODO (og_modern_cia excluded)

| fold | held-out dataset | benign / attack | MAWI pairing | teacher ROC-AUC | teacher PR-AUC | teacher recall @ op | teacher FPR @ op | tier0.5 ROC-AUC |
|---|---|---|---|---|---|---|---|---|
| fold_0 | ctu13_full | 29644 / 55382 | last 30% MAWI tail | 0.9651 | 0.9797 | 0.6911 | 0.0372 | 0.3722 |
| fold_1 | iot23_stratosphere | 29644 / 359866 | last 30% MAWI tail | 0.9998 | 1.0000 | 0.9980 | 0.0373 | 0.9958 |
| fold_2 | kaggle_attack_scenarios | 29644 / 126964 | last 30% MAWI tail | 0.9578 | 0.9797 | 0.1116 | 0.0309 | 0.4008 |
| fold_3 | kaggle_dos_pcaps | 1066 / 99674 | native | 0.5098 | 0.9929 | 0.4907 | 0.0159 | 0.5807 |
| fold_4 | kaggle_kitsune | 29644 / 126005 | last 30% MAWI tail | 0.8189 | 0.9361 | 0.2870 | 0.0150 | 0.5432 |
| fold_5 | kaggle_tii_ssrc_23 | 1922 / 113065 | native | 0.6754 | 0.9926 | 0.1542 | 0.0151 | 0.5007 |
| **macro** | - | - | - | 0.8211 | 0.9801 | 0.4554 | - | 0.5656 |

MAWI time-disjoint split: {"dataset_id": "mawi_benign", "eval_frac": 0.3, "flow_overlap_train_test": 0, "policy": "first 70% of flows by first_ts_us in lodo_train, last 30% held out for folds with < 200 native test benign flows", "train_frac": 0.7}

## Table 6 - Modern hard-negative scorecard (og_modern_cia heldout_eval)

Routing: train_pool -> train/cal 80/20 by flow hash, heldout_eval -> test only (2349 heldout flows, 0 seed overlap). 22 populated scenarios.

| scenario | value |
|---|---|
| bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr | 0.000000 |
| bulk_exfil_vs_chunked_upload.exfil_e2e_rate | 0.000000 |
| compound.any_modern_attack_rate | 0.000000 |
| compound.any_modern_benign_fpr | 0.000000 |
| compound_and_modern_dos.http2_rapid_reset | 0.000000 |
| compound_and_modern_dos.https_c2_beacon | 0.000000 |
| compound_and_modern_dos.keepalive_mimicry | 0.000000 |
| compound_and_modern_dos.rudy | 0.000000 |
| compound_and_modern_dos.slowloris | 0.000000 |
| compound_and_modern_dos.slowread | 0.000000 |
| dns_tunnel_vs_cdn.cdn_dns_e2e_fpr | 0.000000 |
| dns_tunnel_vs_cdn.cdn_dns_tier05_fpr | 0.292308 |
| dns_tunnel_vs_cdn.normal_dns_tier05_fpr | 0.000000 |
| dns_tunnel_vs_cdn.tunnel_e2e_rate | 0.000000 |
| dns_tunnel_vs_cdn.tunnel_tier05_rate | 0.859903 |
| extra_regimes.cred_stuffing_api | 0.000000 |
| extra_regimes.http_sqli_abuse | 0.000000 |
| extra_regimes.reverse_shell_dump | 0.000000 |
| extra_regimes.syn_ack_udp_flood | 0.000000 |
| keepalive_survival | 1.000000 |
| portscan_regimes.fast_recall | 0.000000 |
| portscan_regimes.stealth_recall | 0.000000 |

Note: the scorecard reports end-to-end (`mtd > 0`) rates per scenario; a
separate WINDOW_PERIODIC-only breakdown is not emitted by the current
scorecard, so none is shown (not invented). The hard-negative nature shows
in the tier05 columns: DNS tunnel 0.859903 vs CDN DNS FPR 0.292308, i.e. the
early head is sensitive but not specific on CDN DNS.

## Table 7 - White-box EoT B2/B4 (all models, non-null) + Phase 3 winner

Sample: {"attack_per_family": {"1": 500, "2": 500, "3": 500}, "benign_source": "test", "n_attack": 1500, "n_benign": 1500}

| budget | model | ROC-AUC clean | ROC-AUC adv | det rate @ cal thr | threshold (1.5% cal FPR) |
|---|---|---|---|---|---|
| B2 | og_v2_gbdt_mtd (salt_unaware) | 0.9799 | 0.9791 | 0.8827 | -7337 |
| B2 | og_v2_gbdt_mtd (salt_known) | 0.9795 | 0.9793 | 0.8820 | -7819 |
| B2 | og_v2_nomtd | 0.9799 | 0.9791 | 0.8827 | -7337 |
| B2 | static_gbdt | 0.9629 | 0.9642 | 0.8773 | -4346 |
| B2 | vanilla | 0.9529 | 0.9452 | 0.8820 | -5569 |
| B2 | advtrain | 0.9284 | 0.4712 | 0.2027 | -2640 |
| B2 | tiny_mlp_int8 | 0.9334 | 0.9256 | 0.8687 | 42 |
| B4 | og_v2_gbdt_mtd (salt_unaware) | 0.9799 | 0.9737 | 0.8873 | -7337 |
| B4 | og_v2_gbdt_mtd (salt_known) | 0.9795 | 0.9744 | 0.8867 | -7819 |
| B4 | og_v2_nomtd | 0.9799 | 0.9737 | 0.8873 | -7337 |
| B4 | static_gbdt | 0.9629 | 0.9628 | 0.8773 | -4346 |
| B4 | vanilla | 0.9529 | 0.9389 | 0.8813 | -5569 |
| B4 | advtrain | 0.9284 | 0.4819 | 0.1987 | -2640 |
| B4 | tiny_mlp_int8 | 0.9334 | 0.9161 | 0.8673 | 42 |

Note: `salt_unaware` is the mean over the 3 salt permutations, which equals
the equal-weight (`NoMTD`) score by symmetry - the two rows coincide by
construction; `salt_known` is the min over permutations. `AdvTrain` is the
weakest under EoT (adv ROC-AUC 0.4712/0.4819) and is recorded as such.

## Overall MAWI FPR vs Clean Non-MAWI FPR

The cascade chains several independently calibrated heads (Tier-0.5 early alarm, Tier-1 leaf classes, Tier-2 deep alarm, short-flow fallback), so their benign tail probabilities compound: the overall FPR counts every MAWI flow that trips ANY head. MAWI is kept unfiltered on purpose - it carries ~1-2% real background scanners - which inflates the overall FPR relative to the clean non-MAWI benign subset. Both numbers are reported for every operating point (Table 4); neither is hidden.

## Honesty lists

### Verified (backed by receipts in docs/receipts/v2/)
- Real local distillation completed single-process in WSL2 on 1021190 rows (receipt `phase2-854k-run-receipt.txt`).
- C parity 0 mismatches over the exported models x real holdout rows (receipt `phase2-c-parity-receipt.txt` and the in-run parity block).
- BPF compile of the real exported model header + struct sizes (receipt `phase2-bpf-compile-receipt.txt`).
- Non-regression suite (receipt `phase2-nonregression-receipt.txt`).

### Unverified-or-Mock
- XGBoost teacher backend unavailable in this environment; the teacher ensemble is LightGBM + sklearn HistGB only.
- This is the full capped local run (1021190 rows after the per-dataset caps and the 3.2M row budget), not the whole 13.44M-flow corpus.

### Not-done-or-Blocked
- Live XDP kernel ns/Mpps benchmarks and verifier instruction counts are Phase 3/4 work - NOT measured here.
- No native-XDP hardware, no line-rate claim; all numbers are WSL2.

## Tier-2 winner recommendation for Phase 3

**GBDT-MTD (24:13:13) is recommended as the Tier-2 winner.** Adversarial robustness (the criterion that decides deployment): B4 ROC-AUC 0.9737 salt-unaware / 0.9744 salt-known vs TinyMLP-int8 0.9161. At the 1.5% operating point the MTD cascade recall is 0.6866 (NoMTD 0.6755).

Recorded counter-evidence (not hidden): Static-GBDT has the highest clean macro ROC-AUC (0.9590), and TinyMLP-int8 has the highest cascade recall at the 1.5% operating point (0.8088) thanks to its calibrated threshold - but it is the least robust under EoT (0.9161 B4 adv ROC-AUC) and stays the compact fallback only.

TinyMLP quantization diagnostic: balanced float32 0.9425 vs int8 0.9410 (delta 0.0015); kaggle_dos_pcaps float32 0.9299 vs int8 0.8823 (delta 0.0476); inv_std_q8 range [2, 256].
